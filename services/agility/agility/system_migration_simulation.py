"""System-wise migration simulation on the TechBOM and the Digital Twin.

A bank does not migrate "RSA to ML-KEM" in the abstract. It migrates *a system* — SWIFT
Gateway, Internet Banking — and each system is a stack: applications, the services they
run, the crypto libraries those load, the certificates and keys they hold, the HSM slots
they call, the endpoints they listen on and the peers they call, the servers underneath
and the vendors behind every one of those. Several algorithms run at once across those
applications (an RSA server certificate, ECDHE key exchange, Ed25519 SSH host keys, a
3DES key in the HSM). This module answers, for one system and one algorithm change:

1. **The stack** — every application with its software, hardware, network, vendors and
   the algorithms each one uses for what (``uses``), from the estate graph.
2. **What the change touches** — each use is MOVES (the target can do its job),
   COMPANION (the target cannot — ML-KEM cannot sign — so the role's post-quantum
   companion takes it), NOT_COVERED (companions switched off), or unchanged.
3. **Every required update** — grouped as dependencies, software, hardware, network and
   vendors, each with the current state, what is required, why (with the evidence), how
   blocking it is, who acts and in which phase.
4. **What it does while migrating and when running 24/7** — handshake bytes, network
   traffic, latency, CPU, storage and HSM load, today / during the parallel run / after
   cut-over, from the bank's declared capacity plan, the agents' live samples and the
   algorithm reference figures (:mod:`agility.crypto_reference`); every number carries
   its basis (OBSERVED, MEASURED, DECLARED, REFERENCE, MODELLED).

It composes :func:`agility.bom_migration_impact.simulate_bom_impact` (component statuses
and the system-to-system connections, scoped to this system) rather than re-deriving
them. Pure: reads the graph, the twin and the inputs; writes nothing. A capability the
estate does not show is UNKNOWN, never assumed.
"""

from __future__ import annotations

import re
from datetime import date, datetime, timezone
from typing import Any, Iterable, Mapping

from agility import crypto_reference as ref
from agility.bom_migration_impact import simulate_bom_impact

SCHEMA = "cryptoscan.system-migration-simulation/1"

USE_STATES = ("MOVES", "COMPANION", "NOT_COVERED", "ALREADY_TARGET", "UNCHANGED")
SEVERITIES = ("BLOCKER", "HIGH", "MEDIUM", "LOW", "INFO")
_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
CATEGORIES = ("dependencies", "software", "hardware", "network", "vendors")
PHASES = ("prepare", "parallel run", "cut-over", "retire")

# --------------------------------------------------------------------------- #
# model assumptions — every one is printed with the answer
# --------------------------------------------------------------------------- #
#: round-trip time by who connects (ms)
RTT_MS = {"datacenter": 0.5, "internet": 45.0, "mobile": 70.0, "branch-wan": 30.0, "partner": 60.0}
#: TCP initial congestion window (RFC 6928: 10 segments of 1460 bytes)
INITCWND_BYTES = 14600
#: payload of one packet on a 1500-byte MTU
MSS_BYTES = 1460
#: X.509 overhead per certificate besides key and signature (names, extensions, validity)
CERT_OVERHEAD_BYTES = 450
#: ClientHello without key shares; ServerHello + EncryptedExtensions + Finished
CLIENT_HELLO_BASE = 320
SERVER_FLIGHT_BASE = 230
#: peak hour as a multiple of the daily average, where the plan gives no peak
PEAK_FACTOR = 3.0
#: how long old and new run side by side
PARALLEL_MONTHS = 6
#: JWT header + claims before the signature (bytes) and the browser cookie limit
JWT_BODY_BYTES = 620
COOKIE_LIMIT_BYTES = 4096
#: CPU above this at peak is a capacity problem
CPU_HIGH_PCT = 70.0
#: HSM load above this share of its licensed throughput is a capacity problem
HSM_HIGH_SHARE = 0.80
HSM_WATCH_SHARE = 0.70

ASSUMPTIONS = [
    f"round-trip times: " + ", ".join(f"{k} {v:g} ms" for k, v in RTT_MS.items()),
    f"TCP initial window {INITCWND_BYTES} bytes (10 segments, RFC 6928); one packet carries {MSS_BYTES} bytes",
    f"each certificate adds {CERT_OVERHEAD_BYTES} bytes besides its key and signature; a chain is leaf + issuing CA",
    "algorithm sizes are the standard encodings; speeds are single-core reference figures (AVX2 x86-64), "
    "not measurements of these servers — run `openssl speed` on the target to replace them",
    f"where the capacity plan gives no peak, peak = {PEAK_FACTOR:g} x the daily average",
    f"old and new algorithms run side by side for {PARALLEL_MONTHS} months (dual chains, dual signatures)",
    "during the parallel run key exchange is hybrid (X25519MLKEM768); after cut-over it is the chosen target",
    "traffic and CPU figures count full handshakes only — resumed sessions and requests on an open "
    "connection carry no extra key-exchange or certificate bytes",
]

# --------------------------------------------------------------------------- #
# software knowledge: which release first does what (public release notes)
# --------------------------------------------------------------------------- #
#: library family → {role: (minimum version, note)}; None = no release does it
LIBRARY_SUPPORT: dict[str, dict[str, tuple[str | None, str]]] = {
    "OpenSSL": {"key_establishment": ("3.5", "ML-KEM and X25519MLKEM768 are native from OpenSSL 3.5 (LTS)"),
                "signature": ("3.5", "ML-DSA and SLH-DSA (including in TLS 1.3) are native from OpenSSL 3.5"),
                "symmetric": ("1.0", "AES is in every supported release")},
    "Java runtime (JCA/JCE)": {
        "key_establishment": ("24", "ML-KEM is in the JDK from 24 (JEP 496); hybrid TLS groups in JSSE "
                                    "need a later release — until then Bouncy Castle JSSE"),
        "signature": ("24", "ML-DSA is in the JDK from 24 (JEP 497)"),
        "symmetric": ("1", "AES is in every JDK")},
    "Libgcrypt": {"key_establishment": ("1.11", "ML-KEM (Kyber) from Libgcrypt 1.11"),
                  "signature": (None, "no Libgcrypt release implements ML-DSA"),
                  "symmetric": ("1.0", "AES is in every release")},
    "libsodium": {"key_establishment": (None, "libsodium implements no post-quantum KEM"),
                  "signature": (None, "libsodium implements no post-quantum signature"),
                  "symmetric": ("1.0", "AES-256-GCM / XChaCha20 are available")},
    "GnuTLS": {"key_establishment": ("3.8.9", "X25519MLKEM768 from GnuTLS 3.8.9 (with liboqs/leancrypto)"),
               "signature": ("3.8.9", "ML-DSA from GnuTLS 3.8.9 (with leancrypto)"),
               "symmetric": ("3.0", "AES in every supported release")},
    "BoringSSL": {"key_establishment": ("0", "X25519MLKEM768 is enabled in current BoringSSL"),
                  "signature": ("0", "ML-DSA is available in current BoringSSL"),
                  "symmetric": ("0", "AES available")},
    "liboqs": {"key_establishment": ("0.10", "ML-KEM from liboqs 0.10"),
               "signature": ("0.10", "ML-DSA from liboqs 0.10"), "symmetric": ("0", "n/a")},
}
#: crypto-relevant application packages (name prefix) → {role: (minimum version or None, note)}
PACKAGE_SUPPORT: dict[str, dict[str, tuple[str | None, str]]] = {
    "bcprov-jdk18on": {"key_establishment": ("1.79", "ML-KEM under its final FIPS 203 name from Bouncy Castle 1.79"),
                       "signature": ("1.79", "ML-DSA / SLH-DSA under final FIPS 204/205 names from 1.79")},
    "bcpkix-jdk18on": {"signature": ("1.79", "ML-DSA certificates and CMS signatures from 1.79")},
    "bcprov-jdk15on": {"key_establishment": (None, "the jdk15on line ended at 1.70 without ML-KEM: move to "
                                                   "bcprov-jdk18on 1.79+"),
                       "signature": (None, "the jdk15on line ended at 1.70 without ML-DSA: move to "
                                           "bcprov-jdk18on 1.79+")},
    "nimbus-jose-jwt": {"signature": (None, "no JOSE algorithm identifier for ML-DSA is standardised yet "
                                            "(IETF draft); tokens stay RS256/ES256 until it is")},
    "keycloak-core": {"signature": (None, "the identity server signs tokens with JOSE algorithms; ML-DSA "
                                          "token signing waits on the JOSE standard and a Keycloak release")},
    "jjwt-impl": {"signature": (None, "no ML-DSA JWS algorithm in jjwt")},
    "xmlsec": {"signature": (None, "no XML-DSig algorithm URI for ML-DSA is standardised yet; ISO 20022 "
                                   "signatures follow SWIFT's PKI roadmap")},
    "alliance-access": {"signature": (None, "SWIFT decides when SWIFTNet PKI / LAU move to post-quantum "
                                            "signatures — a vendor roadmap item, not a bank upgrade"),
                        "key_establishment": (None, "SWIFTNet link encryption is SWIFT-managed")},
    "com.ibm.mq.allclient": {"key_establishment": ("follows the JDK", "MQ TLS uses the JVM's JSSE: it gains "
                                                                      "ML-KEM when the JDK does")},
    "postgresql": {"key_establishment": ("follows the JDK", "the JDBC driver's TLS is the JVM's JSSE")},
    "payshield-client": {"signature": (None, "host commands for post-quantum keys need HSM firmware that "
                                             "supports them")},
    "tomcat-embed-core": {"key_establishment": ("follows the JDK", "Tomcat TLS is JSSE (or OpenSSL via tomcat-native)")},
}
#: services whose configuration must change, by executable name → (role → (min version, change))
SERVICE_SUPPORT: dict[str, dict[str, tuple[str | None, str]]] = {
    "nginx": {"key_establishment": (None, "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1; ssl_protocols TLSv1.3 "
                                          "(with OpenSSL 3.5 underneath)"),
              "signature": (None, "a second ssl_certificate / ssl_certificate_key pair carrying the new key, "
                                  "so old clients keep the old chain")},
    "postgres": {"key_establishment": ("18", "PostgreSQL 18 adds ssl_groups (a list incl. hybrid groups); "
                                             "15–17 accept one EC curve only"),
                 "signature": (None, "ssl_cert_file / ssl_key_file with the new key once clients trust the chain")},
    "sshd": {"key_establishment": ("9.9", "OpenSSH 9.9+: KexAlgorithms mlkem768x25519-sha256 "
                                          "(sntrup761x25519-sha512 from 8.5)"),
             "signature": (None, "no OpenSSH release has a post-quantum host-key or user-key signature")},
    "java": {"key_establishment": (None, "jdk.tls.namedGroups / application TLS settings"),
             "signature": (None, "keystores and signing code take the new algorithm name")},
}
#: operating system → the release that ships OpenSSL 3.5
OS_UPGRADE = {"debian": ("13", "Debian 13 (trixie) ships OpenSSL 3.5"),
              "alpine": ("3.22", "Alpine 3.22 ships OpenSSL 3.5"),
              "ubuntu": ("25.04", "Ubuntu 25.04+ ships OpenSSL 3.5"),
              "rhel": ("10", "RHEL 10 ships OpenSSL 3.5 with ML-KEM/ML-DSA")}
#: protocol / ecosystem limits outside the bank's control
ECOSYSTEM = {
    "internet": "public browsers negotiate X25519MLKEM768 today, but no browser accepts an ML-DSA server "
                "certificate on the public web yet",
    "mobile": "the bank ships the app, so it can carry an ML-KEM-capable TLS stack; ML-DSA server certificates "
              "need the app's own trust store or pinning",
    "partner": "the partner network (SWIFTNet) sets its own PKI and transport crypto",
    "branch-wan": "branch clients are bank-managed endpoints; their TLS stack must be upgraded with the server",
    "datacenter": "both ends are bank systems in the twin",
}


def _ver(value: Any) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", str(value or ""))[:4]) or (0,)


def _at_least(version: Any, minimum: str | None) -> bool | None:
    if minimum is None:
        return False
    if not re.match(r"^\d", minimum):
        return None
    if not version:
        return None
    return _ver(version) >= _ver(minimum)


def _fmt_bytes(n: float | int | None) -> str | None:
    if n is None:
        return None
    n = float(n)
    for unit, size in (("TB", 1e12), ("GB", 1e9), ("MB", 1e6), ("KB", 1e3)):
        if abs(n) >= size:
            return f"{n / size:.1f} {unit}"
    return f"{n:.0f} B"


def _num(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


# --------------------------------------------------------------------------- #
# reading the estate graph
# --------------------------------------------------------------------------- #

class _Estate:
    def __init__(self, assets: Iterable[Mapping[str, Any]], relationships: Iterable[Mapping[str, Any]],
                 evidence: Iterable[Mapping[str, Any]]):
        self.assets = {str(a["asset_id"]): dict(a) for a in assets}
        self.out: dict[str, list[tuple[str, str]]] = {}
        self.inc: dict[str, list[tuple[str, str]]] = {}
        for r in relationships:
            s, p, o = str(r["subject"]), str(r["predicate"]), str(r["object"])
            if s in self.assets and o in self.assets:
                self.out.setdefault(s, []).append((p, o))
                self.inc.setdefault(o, []).append((p, s))
        self.facts: dict[str, list[dict[str, Any]]] = {}
        for e in evidence:
            row = {"evidence_id": e.get("evidence_id") or e.get("ref"), "type": e.get("evidence_type"),
                   **dict(e.get("facts") or {})}
            self.facts.setdefault(str(e.get("target")), []).append(row)

    def type(self, aid: str) -> str:
        return str(self.assets.get(aid, {}).get("type") or "")

    def name(self, aid: str) -> str:
        return str(self.assets.get(aid, {}).get("name") or aid)

    def attrs(self, aid: str) -> dict[str, Any]:
        return dict(self.assets.get(aid, {}).get("attributes") or {})

    def objs(self, aid: str, predicate: str, kind: str | None = None) -> list[str]:
        return [o for p, o in self.out.get(aid, []) if p == predicate and (kind is None or self.type(o) == kind)]

    def subs(self, aid: str, predicate: str, kind: str | None = None) -> list[str]:
        return [s for p, s in self.inc.get(aid, []) if p == predicate and (kind is None or self.type(s) == kind)]

    def fact(self, aid: str, key: str) -> Any:
        for row in self.facts.get(aid, []):
            if row.get(key) not in (None, "", [], {}):
                return row[key]
        return None

    def vendor_of(self, aid: str) -> tuple[str | None, str | None]:
        for vid in self.objs(aid, "provided_by", "VENDOR"):
            ident = self.assets[vid].get("identity") or {}
            return str(ident.get("name") or self.name(vid)), vid
        return None, None


def _suite(name: str) -> dict[str, str | None]:
    """``ECDHE-RSA-AES256-GCM-SHA384`` → kex ECDH, auth RSA, cipher AES-256; ``AES256-SHA`` → RSA key transport."""
    s = name.upper().strip("'\" ")
    if s.startswith("TLS_"):  # TLS 1.3 suites carry no key exchange or authentication
        return {"kex": "ECDH", "auth": None, "cipher": "AES-256" if "256" in s else
                ("ChaCha20" if "CHACHA" in s else "AES-128")}
    parts = s.split("-")
    kex = "ECDH" if parts[0] in ("ECDHE", "EECDH") else "DH" if parts[0] in ("DHE", "EDH") else "RSA"
    auth = "ECDSA" if "ECDSA" in parts else ("RSA" if kex != "RSA" and "RSA" in parts else ("RSA" if kex == "RSA" else None))
    cipher = ("3DES" if "DES" in s and "3" in s or "DES-CBC3" in s else "ChaCha20" if "CHACHA" in s else
              "AES-256" if "AES256" in s else "AES-128" if "AES128" in s else None)
    return {"kex": kex, "auth": auth, "cipher": cipher}


_SSH_KEX = {"curve25519": ("X25519", "ECDH"), "ecdh-sha2-nistp": ("ECDH-P256", "ECDH"),
            "diffie-hellman": ("DH-2048", "DH"), "sntrup761": ("sntrup761x25519 (hybrid PQ)", "PQ-HYBRID"),
            "mlkem768": ("X25519MLKEM768", "ML-KEM")}


# --------------------------------------------------------------------------- #
# the system's stack and its crypto uses
# --------------------------------------------------------------------------- #

def _stack(est: _Estate, sid: str, twin: Mapping[str, Any]) -> dict[str, Any]:
    hosts = sorted(est.subs(sid, "part_of", "HOST"))
    certs_by_asset = {str(c.get("asset_id")): c for c in twin.get("certificates") or [] if c.get("asset_id")}
    issuer_key: dict[str, tuple[str | None, int | None]] = {}
    for c in certs_by_asset.values():
        issuer_key[str(c.get("subject") or "")] = (c.get("public_key_algorithm"), c.get("public_key_bits"))

    apps = sorted(est.subs(sid, "part_of", "APPLICATION"), key=est.name)
    assigned: set[str] = set()
    app_rows: list[dict[str, Any]] = []
    for app in apps:
        services = sorted(est.subs(app, "part_of", "SERVICE"), key=est.name)
        assigned.update(services)
        app_rows.append({"id": app, "name": est.name(app), "services": services,
                         "members": [m for p, m in est.inc.get(app, []) if p == "part_of" and est.type(m) != "SERVICE"],
                         "host": next(iter(est.objs(app, "runs_on", "HOST")), None)})
    for host in hosts:
        loose = [s for s in est.subs(host, "runs_on", "SERVICE") if s not in assigned]
        if loose:
            app_rows.append({"id": f"{host}#unmapped", "name": f"Host services on {est.name(host)} (no application)",
                             "services": sorted(set(loose), key=est.name), "members": [], "host": host,
                             "unmapped": True})

    def host_info(host: str | None) -> dict[str, Any]:
        if not host:
            return {}
        attrs = est.attrs(host)
        info: dict[str, Any] = {"id": host, "name": est.name(host), "fqdn": attrs.get("fqdn"),
                                "os": attrs.get("os") or est.fact(host, "os"), "os_id": attrs.get("os_id"),
                                "os_version": attrs.get("os_version"), "ip": (attrs.get("ip_addresses") or [None])[0]}
        for hw in est.objs(host, "hosted_on", "HARDWARE"):
            info["platform"] = est.name(hw)
            info["platform_id"] = hw
            for row in est.facts.get(hw, []):
                for key in ("end_of_life", "warranty_end", "warranty_state", "platform", "location", "model",
                            "manufacturer"):
                    if row.get(key) and key not in info:
                        info[key] = row[key]
            for comp in est.subs(hw, "part_of", "HARDWARE"):
                cpus = est.fact(comp, "logical_cpus")
                if cpus:
                    info["logical_cpus"] = int(cpus)
                    info["cpu_model"] = est.fact(comp, "model")
                mem = est.fact(comp, "total_mb")
                if mem:
                    info["memory_mb"] = int(mem)
                if est.fact(comp, "speed_mbps"):
                    info["nic_mbps"] = est.fact(comp, "speed_mbps")
                if est.fact(comp, "device") == "tpm0":
                    info["tpm"] = est.fact(comp, "version")
                flags = est.fact(comp, "supported_algorithms")
                if flags and est.fact(comp, "basis") == "CPU feature flags":
                    info["cpu_crypto"] = flags
        return info

    host_cache = {h: host_info(h) for h in hosts}
    out_apps = []
    for app in app_rows:
        uses: list[dict[str, Any]] = []
        libraries: dict[str, dict[str, Any]] = {}
        packages: dict[str, dict[str, Any]] = {}
        listens: dict[str, dict[str, Any]] = {}
        peers: dict[str, dict[str, Any]] = {}
        hsms: dict[str, dict[str, Any]] = {}
        certs: dict[str, dict[str, Any]] = {}
        protocols: set[str] = set()
        host = app.get("host") or (est.objs(app["services"][0], "runs_on", "HOST") or [None])[0] if app["services"] else app.get("host")
        hinfo = host_cache.get(host) or host_info(host)

        def add_use(component: str, ctype: str, algorithm: str, role: str, purpose: str, protocol: str | None,
                    basis: str, asset_id: str | None = None, key_size: Any = None, owner: str = "application",
                    evidence: Any = None, detail: str | None = None, slot_owner: str | None = None) -> None:
            key = (component, canonical_or(algorithm, key_size), role, purpose)
            if any((u["component"], u["reference"], u["role"], u["purpose"]) == key for u in uses):
                return
            uses.append({"component": component, "component_type": ctype, "asset_id": asset_id,
                         "algorithm": algorithm if not key_size else f"{algorithm}-{key_size}"
                         if not re.search(r"\d", algorithm) else algorithm,
                         "reference": canonical_or(algorithm, key_size), "family": ref.family(algorithm),
                         "role": role, "purpose": purpose, "protocol": protocol, "basis": basis,
                         "owner": owner, "evidence": evidence, "detail": detail, "slot_owner": slot_owner})

        tls_services: set[str] = set()
        for svc in app["services"]:
            sname = est.name(svc)
            for lib in est.objs(svc, "uses_crypto_library", "LIBRARY"):
                attrs = est.attrs(lib)
                fam = attrs.get("family") or est.fact(lib, "library") or est.name(lib)
                version = attrs.get("version") or est.fact(lib, "version")
                if fam == "Java runtime (JCA/JCE)":
                    m = re.search(r"java-(\d+)", str(attrs.get("path") or ""))
                    version = version or (m.group(1) if m else None)
                vendor, _ = est.vendor_of(lib)
                pkg = next(iter(est.objs(lib, "part_of", "PACKAGE")), None)
                key = f"{fam} {version or ''}".strip()
                row = libraries.setdefault(key, {"name": key, "family": fam, "version": version, "vendor": vendor,
                                                 "package": est.name(pkg) if pkg else attrs.get("package"),
                                                 "used_by": [], "asset_ids": []})
                if sname not in row["used_by"]:
                    row["used_by"].append(sname)
                row["asset_ids"].append(lib)
            for ep in est.objs(svc, "exposes", "NETWORK_ENDPOINT"):
                ident = est.assets[ep].get("identity") or {}
                listens[ep] = {"id": ep, "name": est.name(ep), "port": ident.get("port"), "service": sname,
                               "bind": est.fact(ep, "bind_addresses")}
            for ep in est.objs(svc, "connects_to", "NETWORK_ENDPOINT"):
                ident = est.assets[ep].get("identity") or {}
                peers[ep] = {"id": ep, "name": est.name(ep), "host": ident.get("host"), "port": ident.get("port"),
                             "service": sname}
            for hsm in est.objs(svc, "uses_hsm", "HSM"):
                attrs = est.attrs(hsm)
                slots = est.fact(hsm, "key_slots") or []
                caps = next((r.get("supported_algorithms") for r in est.facts.get(hsm, [])
                             if r.get("role") == "capability"), None)
                vendor, _ = est.vendor_of(hsm)
                hsms[hsm] = {"id": hsm, "name": est.name(hsm), "model": attrs.get("model"),
                             "firmware": attrs.get("firmware") or est.fact(hsm, "firmware"),
                             "vendor": vendor or (est.assets[hsm].get("identity") or {}).get("vendor"),
                             "slots": slots, "supported_algorithms": caps,
                             "licensed_ops": _num(est.fact(hsm, "licensed_operations_per_second")),
                             "fips_mode": est.fact(hsm, "fips_mode"), "address": attrs.get("address"),
                             "service": sname}
                own_device = bool(set(est.objs(hsm, "hosted_on", "HOST")) & set(est.objs(svc, "runs_on", "HOST")))
                for slot in slots:
                    owner_app = slot.get("application")
                    # the key-custodian register names the owning application; the HSM appliance holds them all;
                    # a slot with no owner is shown on every client (it cannot be attributed)
                    if owner_app and owner_app != app["name"] and not own_device:
                        continue
                    alg = str(slot.get("algorithm") or "")
                    roles = ref.roles_of(alg)
                    usage = str(slot.get("usage") or "")
                    role = "signature" if "sign" in usage.lower() or roles == ("signature",) else \
                        (roles[0] if roles else "symmetric")
                    if ref.family(alg) == "RSA" and "sign" not in usage.lower():
                        role = "signature"
                    add_use(f"HSM slot {slot.get('slot')} {slot.get('label')}", "HSM", alg, role,
                            f"HSM key — {usage}", "HSM host command", "OBSERVED", hsm,
                            owner="key custodians (HSM)",
                            detail=est.name(hsm) + (f" · owned by {owner_app}" if owner_app else
                                                    " · owner not in the key register"),
                            slot_owner=owner_app)
            # TLS / SSH configuration of the service
            for row in est.facts.get(svc, []):
                setting = str(row.get("setting") or "")
                ev = row.get("evidence_id")
                if row.get("role") in ("enabled-protocol", "minimum-protocol") and row.get("protocol"):
                    protocols.add(str(row["protocol"]))
                    tls_services.add(svc)
                if setting.endswith("ssl_ciphers"):
                    tls_services.add(svc)
                    names = row.get("algorithms") or []
                    value = str(row.get("value") or "")
                    if not names and value:
                        if "ALL" in value.upper() or "SECLEVEL=0" in value.upper():
                            for fam, role, alg in (("RSA", "key_establishment", "RSA-KT-2048"),
                                                   ("ECDH", "key_establishment", "ECDHE"),
                                                   ("DH", "key_establishment", "DHE"),
                                                   ("3DES", "symmetric", "3DES")):
                                add_use(sname, "SERVICE", alg, role,
                                        "TLS key exchange" if role != "symmetric" else "TLS bulk cipher",
                                        "TLS", "CONFIGURED", svc, evidence=ev,
                                        detail=f"cipher string {value} enables it")
                        continue
                    for suite in names:
                        parsed = _suite(str(suite))
                        if parsed["kex"] == "RSA":
                            add_use(sname, "SERVICE", "RSA-KT-2048", "key_establishment",
                                    "TLS key exchange (RSA key transport)", "TLS 1.2", "CONFIGURED", svc,
                                    evidence=ev, detail=f"suite {suite} — no forward secrecy")
                        elif parsed["kex"]:
                            add_use(sname, "SERVICE", "ECDHE" if parsed["kex"] == "ECDH" else "DHE",
                                    "key_establishment", "TLS key exchange", "TLS", "CONFIGURED", svc,
                                    evidence=ev, detail=f"suite {suite}")
                        if parsed["cipher"] == "3DES":
                            add_use(sname, "SERVICE", "3DES", "symmetric", "TLS bulk cipher", "TLS", "CONFIGURED",
                                    svc, evidence=ev, detail=f"suite {suite}")
                elif setting == "sshd KexAlgorithms":
                    for name in row.get("algorithms") or []:
                        for prefix, (alg, _fam) in _SSH_KEX.items():
                            if str(name).startswith(prefix):
                                add_use(sname, "SERVICE", alg, "key_establishment", "SSH key exchange", "SSH",
                                        "CONFIGURED", svc, evidence=ev, detail=str(name))
                elif setting in ("sshd HostKeyAlgorithms", "sshd PubkeyAcceptedAlgorithms"):
                    for name in row.get("algorithms") or []:
                        if "rsa" in str(name).lower():
                            add_use(sname, "SERVICE", "RSA", "signature",
                                    "SSH host authentication" if "HostKey" in setting else "SSH user authentication",
                                    "SSH", "CONFIGURED", svc, evidence=ev, detail=f"{name} (RSA with SHA-1)")
                elif setting == "sshd Ciphers":
                    for name in row.get("algorithms") or []:
                        if "3des" in str(name).lower():
                            add_use(sname, "SERVICE", "3DES", "symmetric", "SSH bulk cipher", "SSH", "CONFIGURED",
                                    svc, evidence=ev, detail=str(name))
            for key in est.objs(svc, "uses_key", "KEY_METADATA"):
                alg = est.fact(key, "algorithm")
                if alg:
                    add_use(est.name(key), "KEY_METADATA", str(alg), "signature",
                            "SSH host key" if est.fact(key, "protocol") == "SSH" else "key",
                            est.fact(key, "protocol"), "OBSERVED", key, key_size=est.fact(key, "key_size"),
                            owner="system administrators")
            for cert in est.objs(svc, "uses_certificate", "CERTIFICATE"):
                certs[cert] = {"served": True, "by": sname}
            for ep in est.objs(svc, "terminates_tls_for", "NETWORK_ENDPOINT") + list(listens):
                for cert in est.objs(ep, "uses_certificate", "CERTIFICATE"):
                    certs.setdefault(cert, {"served": True, "by": sname})
            if svc in tls_services and not any(u["role"] == "key_establishment" and u["component"] == sname
                                               for u in uses):
                add_use(sname, "SERVICE", "ECDHE", "key_establishment", "TLS key exchange", "TLS 1.3",
                        "INFERRED", svc, detail="TLS 1.3 always uses (EC)DHE groups (library defaults)")
        for member in app["members"]:
            kind = est.type(member)
            if kind == "CERTIFICATE":
                certs.setdefault(member, {"served": False, "by": None})
            elif kind == "KEY_METADATA":
                alg = est.fact(member, "algorithm")
                if alg:
                    add_use(est.name(member), "KEY_METADATA", str(alg), "signature",
                            "SSH host key" if est.fact(member, "protocol") == "SSH" else "key",
                            est.fact(member, "protocol"), "OBSERVED", member, key_size=est.fact(member, "key_size"),
                            owner="system administrators")
            elif kind == "PACKAGE":
                attrs = est.attrs(member)
                vendor, _ = est.vendor_of(member)
                packages[est.name(member)] = {"name": est.name(member), "version": attrs.get("version"),
                                              "ecosystem": attrs.get("ecosystem"), "vendor": vendor, "id": member}
        # libraries' own packages (OS packages) count as the app's software too
        for lib in libraries.values():
            if lib.get("package") and lib["package"] not in packages:
                packages[lib["package"]] = {"name": lib["package"], "version": lib.get("version"),
                                            "ecosystem": "os", "vendor": lib.get("vendor"), "id": None}
        cert_rows = []
        issuers_here = {str((certs_by_asset.get(c) or {}).get("issuer") or "") for c in certs}
        for cert, how in certs.items():
            info = certs_by_asset.get(cert) or {}
            subject = str(info.get("subject") or est.name(cert))
            is_chain = subject in issuers_here and subject != str(info.get("issuer"))
            key_alg = info.get("public_key_algorithm") or est.fact(cert, "algorithm")
            bits = info.get("public_key_bits") or est.fact(cert, "key_size")
            sig_alg = info.get("signature_algorithm")
            location = est.fact(cert, "observed_at_location")
            purpose = ("certificate chain (issuing CA)" if is_chain else
                       "TLS server certificate" if how["served"] else "application signing / trust certificate")
            owner = "PKI (certificate authority)" if is_chain else "application"
            cert_rows.append({"id": cert, "name": est.name(cert), "subject": subject, "issuer": info.get("issuer"),
                              "key": f"{key_alg}-{bits}" if key_alg and bits else key_alg, "key_algorithm": key_alg,
                              "bits": bits, "signature_algorithm": sig_alg, "purpose": purpose,
                              "served_by": how.get("by"), "expires_in_days": info.get("days_until_expiry"),
                              "location": location, "chain": is_chain,
                              "self_signed": subject == str(info.get("issuer"))})
            if key_alg:
                add_use(est.name(cert), "CERTIFICATE", str(key_alg),
                        "signature", purpose, "X.509 / TLS" if how["served"] else "X.509", "OBSERVED", cert,
                        key_size=bits, owner=owner, detail=f"expires in {info.get('days_until_expiry')} d"
                        if info.get("days_until_expiry") is not None else None)
            if sig_alg and not is_chain:
                issuer = str(info.get("issuer") or "")
                ikey = issuer_key.get(issuer, (None, None))
                add_use(f"{est.name(cert)} (issuer signature)", "CERTIFICATE", str(sig_alg), "signature",
                        "certificate signature by " + (issuer.split(",")[0].replace("CN=", "") or "issuer"),
                        "X.509", "OBSERVED", cert, key_size=ikey[1] if ref.family(ikey[0]) == ref.family(sig_alg)
                        else None, owner="PKI (certificate authority)" if issuer != subject else "application")
        workload = None
        if not app.get("unmapped"):
            raw = est.fact(app["id"], "workload")
            workload = dict(raw) if isinstance(raw, Mapping) else None
        out_apps.append({
            "id": app["id"], "name": app["name"], "host": hinfo.get("name"), "host_id": host,
            "unmapped": bool(app.get("unmapped")),
            "services": [est.name(s) for s in app["services"]],
            "libraries": sorted(libraries.values(), key=lambda r: r["name"]),
            "packages": sorted(packages.values(), key=lambda r: r["name"]),
            "certificates": sorted(cert_rows, key=lambda r: (r["chain"], r["name"])),
            "listens": sorted(listens.values(), key=lambda r: str(r["port"])),
            "peers": sorted(peers.values(), key=lambda r: r["name"]),
            "hsms": list(hsms.values()),
            "protocols": sorted(protocols),
            "uses": uses,
            "algorithms": sorted({u["algorithm"] for u in uses}),
            "workload": workload,
        })
    return {"hosts": [host_cache[h] for h in hosts], "applications": out_apps}


def canonical_or(algorithm: Any, bits: Any = None) -> str:
    if str(algorithm).upper() in ("ECDHE", "ECDH"):
        return "X25519"
    if str(algorithm).upper() in ("DHE",):
        return "DH-2048"
    return ref.canonical(algorithm, bits) or str(algorithm)


# --------------------------------------------------------------------------- #
# the change, use by use
# --------------------------------------------------------------------------- #

def _resolve(use: Mapping[str, Any], source_family: str | None, target: str, companions: bool) -> dict[str, Any]:
    if use["family"] is None or source_family is None or use["family"] != source_family:
        if ref.family(use["algorithm"]) == ref.family(target) and ref.family(target) is not None:
            return {"state": "ALREADY_TARGET", "new": None, "why": f"already {use['algorithm']}"}
        return {"state": "UNCHANGED", "new": None, "why": f"{use['algorithm']} is not part of this change"}
    target_roles = ref.roles_of(target)
    if use["role"] in target_roles:
        new = target
        if use["role"] == "key_establishment" and use.get("protocol", "").startswith("SSH") and ref.family(target) == "ML-KEM":
            new = "mlkem768x25519-sha256"
        return {"state": "MOVES", "new": new, "why": f"{target} does {ref.ROLE_LABEL[use['role']]}"}
    companion = ref.COMPANION.get(use["role"])
    if companions and companion:
        return {"state": "COMPANION", "new": companion,
                "why": f"{target} cannot do {ref.ROLE_LABEL[use['role']]}; its post-quantum companion "
                       f"{companion} takes this use"}
    return {"state": "NOT_COVERED", "new": None,
            "why": f"{target} cannot do {ref.ROLE_LABEL[use['role']]} — this use keeps {use['algorithm']} "
                   f"(quantum-vulnerable) unless a second change moves it, e.g. to {companion}"}


# --------------------------------------------------------------------------- #
# performance, traffic, latency, storage, HSM
# --------------------------------------------------------------------------- #

def _sig(name: str | None, bits: Any = None) -> dict[str, Any]:
    return ref.spec(name, bits) or ref.ALGORITHMS["RSA-2048"] | {"name": "RSA-2048"}


def _handshake(kex: str, leaf: dict[str, Any], issuer: dict[str, Any]) -> dict[str, Any]:
    k = ref.spec(kex) or {"name": kex, **ref.ALGORITHMS["X25519"]}
    chain = (leaf["public_key"] + issuer["signature"] + CERT_OVERHEAD_BYTES) + \
            (issuer["public_key"] + issuer["signature"] + CERT_OVERHEAD_BYTES)
    client = CLIENT_HELLO_BASE + k["client_share"]
    server = SERVER_FLIGHT_BASE + k["server_share"] + chain + leaf["signature"]
    server_ms = k["server_ms"] + (0.0 if k["name"].startswith("RSA-KT") else 1000.0 / leaf["sign"])
    client_ms = k["client_ms"] + 1000.0 / leaf["verify"] + 2 * 1000.0 / issuer["verify"]
    return {"kex": k["name"], "leaf": leaf["name"], "chain_signer": issuer["name"],
            "client_hello_bytes": client, "server_flight_bytes": server, "total_bytes": client + server,
            "client_hello_packets": -(-client // MSS_BYTES),
            "extra_round_trips": 1 if server > INITCWND_BYTES else 0,
            "server_cpu_ms": round(server_ms, 3), "client_cpu_ms": round(client_ms, 3)}


def _impact(app: Mapping[str, Any], resolved: list[tuple[dict[str, Any], dict[str, Any]]], target: str,
            host: Mapping[str, Any], perf: Mapping[str, Any] | None) -> dict[str, Any] | None:
    w = dict(app.get("workload") or {})
    changing = [(u, r) for u, r in resolved if r["state"] in ("MOVES", "COMPANION")]
    if not w or not changing:
        return None
    clients = str(w.get("clients") or "datacenter")
    rtt = RTT_MS.get(clients, 1.0)
    cpus = int(host.get("logical_cpus") or 0) or None
    rows: list[dict[str, Any]] = []
    problems: list[dict[str, Any]] = []

    def metric(area: str, label: str, today: Any, during: Any, after: Any, unit: str, basis: str,
               note: str | None = None, fmt: str | None = None) -> None:
        rows.append({"area": area, "metric": label, "today": today, "during": during, "after": after,
                     "unit": unit, "basis": basis, "note": note, "format": fmt})

    def problem(phase: str, area: str, severity: str, title: str, detail: str, action: str) -> None:
        problems.append({"phase": phase, "area": area, "severity": severity, "title": title, "detail": detail,
                         "action": action, "application": app["name"]})

    new_of = {(u["component"], u["role"], u["purpose"]): r for u, r in resolved}

    # ---- TLS handshakes ------------------------------------------------------------ #
    served = [c for c in app.get("certificates") or [] if c["purpose"] == "TLS server certificate"]
    peak = _num(w.get("peak_new_tls_sessions_per_second"))
    daily = _num(w.get("daily_new_tls_sessions"))
    if served and (peak or daily):
        leaf_c = served[0]
        leaf_now = _sig(leaf_c["key_algorithm"], leaf_c["bits"])
        issuer_name = leaf_c.get("signature_algorithm")
        issuer_now = _sig(issuer_name, 3072 if ref.family(issuer_name) == "RSA" else None)
        kex_uses = [u for u, _ in resolved if u["role"] == "key_establishment" and u["protocol"] and
                    "TLS" in u["protocol"]]
        kex_now = "X25519" if any(u["reference"] == "X25519" for u in kex_uses) else \
            (kex_uses[0]["reference"] if kex_uses else "X25519")
        if kex_now == "RSA-KT-2048" and any(u["reference"] == "X25519" for u in kex_uses):
            kex_now = "X25519"
        kex_change = next((r for u, r in resolved if u["role"] == "key_establishment" and "TLS" in str(u["protocol"])
                           and r["state"] in ("MOVES", "COMPANION") and u["reference"] == kex_now), None) or \
            next((r for u, r in resolved if u["role"] == "key_establishment" and "TLS" in str(u["protocol"])
                  and r["state"] in ("MOVES", "COMPANION")), None)
        leaf_change = new_of.get((leaf_c["name"], "signature", leaf_c["purpose"]))
        chain_change = next((r for u, r in resolved if u["component"].endswith("(issuer signature)") and
                             u["component"].startswith(leaf_c["name"]) and r["state"] in ("MOVES", "COMPANION")), None)
        kex_after = (kex_change or {}).get("new") or kex_now
        kex_during = "X25519MLKEM768" if kex_change and ref.family(kex_after) == "ML-KEM" else kex_after
        leaf_after = _sig(leaf_change["new"]) if leaf_change and leaf_change.get("new") else leaf_now
        issuer_after = _sig(chain_change["new"]) if chain_change and chain_change.get("new") else issuer_now
        now = _handshake(kex_now, leaf_now, issuer_now)
        dur = _handshake(kex_during, leaf_after, issuer_after)
        aft = _handshake(kex_after, leaf_after, issuer_after)
        metric("network", "bytes per full TLS handshake", now["total_bytes"], dur["total_bytes"], aft["total_bytes"],
               "bytes", "REFERENCE", f"{now['kex']} + {now['leaf']} chain today → {aft['kex']} + {aft['leaf']} chain")
        metric("network", "ClientHello size", now["client_hello_bytes"], dur["client_hello_bytes"],
               aft["client_hello_bytes"], "bytes", "REFERENCE",
               f"{dur['client_hello_packets']} packet(s) during the parallel run")
        metric("network", "server first flight", now["server_flight_bytes"], dur["server_flight_bytes"],
               aft["server_flight_bytes"], "bytes", "REFERENCE", f"TCP initial window {INITCWND_BYTES} bytes")
        if daily:
            metric("network", "handshake traffic per day", now["total_bytes"] * daily, dur["total_bytes"] * daily,
                   aft["total_bytes"] * daily, "bytes/day", "MODELLED",
                   f"{int(daily):,} new sessions a day (capacity plan)", fmt="bytes")
        if peak:
            metric("network", "handshake bandwidth at peak", round(now["total_bytes"] * peak * 8 / 1e6, 2),
                   round(dur["total_bytes"] * peak * 8 / 1e6, 2), round(aft["total_bytes"] * peak * 8 / 1e6, 2),
                   "Mbit/s", "MODELLED", f"{peak:g} new sessions/s at peak (capacity plan)")
        measured = (perf or {}).get("tls_handshake_ms")
        measured = _num(measured.get("value")) if isinstance(measured, Mapping) else _num(measured)
        if measured is not None:
            delta = [round(h["extra_round_trips"] * rtt + h["server_cpu_ms"] + h["client_cpu_ms"]
                           - (now["extra_round_trips"] * rtt + now["server_cpu_ms"] + now["client_cpu_ms"]), 2)
                     for h in (now, dur, aft)]
            metric("latency", "TLS handshake time (agent probe)", measured, round(measured + delta[1], 2),
                   round(measured + delta[2], 2), "ms", "MEASURED+MODELLED",
                   "measured by the host's agent today; the change adds the modelled difference")
        lat = [round(h["extra_round_trips"] * rtt + h["server_cpu_ms"] + h["client_cpu_ms"], 2) for h in (now, dur, aft)]
        hrr = rtt if kex_change else 0.0
        metric("latency", "time added per new connection (vs a zero-cost handshake)", lat[0], round(lat[1] + 0, 2),
               lat[2], "ms", "MODELLED", f"{clients} clients, RTT {rtt:g} ms; CPU on both ends included")
        if hrr:
            metric("latency", "clients that guess the wrong key share (HelloRetryRequest)", 0, round(hrr, 1), 0,
                   "ms extra", "MODELLED", "a client offering only the old group to a hybrid-first server, or the "
                                         "reverse, pays one more round trip until both sides prefer the same group")
        server_cores = [round((peak or (daily or 0) * PEAK_FACTOR / 86400) * h["server_cpu_ms"] / 1000, 3)
                        for h in (now, dur, aft)]
        metric("performance", "server CPU for handshakes at peak", server_cores[0], server_cores[1], server_cores[2],
               "cores", "MODELLED", f"{peak or 'derived'} handshakes/s × CPU per handshake")
        if cpus:
            base = _num(((perf or {}).get("cpu_pct") or {}).get("value")) if isinstance((perf or {}).get("cpu_pct"), Mapping) \
                else _num((perf or {}).get("cpu_pct"))
            added = [round(c / cpus * 100, 2) for c in server_cores]
            if base is not None:
                proj = [round(base - added[0] + a, 1) for a in added]
                metric("performance", f"host CPU — live sample + the change ({cpus} vCPU)", proj[0], proj[1], proj[2], "%",
                       "MEASURED+MODELLED", f"live sample {base:g}% plus the modelled handshake change")
                if proj[2] > CPU_HIGH_PCT or proj[1] > CPU_HIGH_PCT:
                    problem("running 24/7", "performance", "HIGH",
                            f"{app['host']} CPU reaches {max(proj[1], proj[2]):g}% at peak",
                            f"measured {base:g}% now; the new handshakes add {max(added) - added[0]:.1f} points",
                            "add vCPU or offload TLS before the cut-over")
            else:
                metric("performance", f"handshake share of host CPU at peak ({cpus} vCPU)", added[0], added[1],
                       added[2], "%", "MODELLED", "no live CPU sample from this host — the base load is unknown")
        if dur["client_hello_packets"] > 1:
            problem("during migration", "network",
                    "HIGH" if clients in ("internet", "mobile", "branch-wan", "partner") else "MEDIUM",
                    f"ClientHello grows to {dur['client_hello_bytes']} bytes — two packets",
                    "firewalls, IDS/IPS, WAFs and load balancers that read the SNI from the first packet, or drop a "
                    "fragmented ClientHello, break the connection for hybrid-capable clients",
                    "test every middlebox on the path to these endpoints with an X25519MLKEM768 ClientHello first")
        if aft["extra_round_trips"] > now["extra_round_trips"] or dur["extra_round_trips"] > now["extra_round_trips"]:
            problem("running 24/7", "latency", "HIGH" if rtt >= 30 else "MEDIUM",
                    f"server flight {aft['server_flight_bytes']:,} bytes exceeds the TCP initial window",
                    f"every new connection waits one more round trip ({rtt:g} ms for {clients} clients)",
                    "shorten the chain (no intermediates the client already has), enable session resumption, "
                    "or raise initcwnd on the TLS terminator")
        if dur["total_bytes"] > now["total_bytes"] * 1.5 and daily:
            problem("running 24/7", "network", "MEDIUM",
                    f"handshake traffic grows {_fmt_bytes((aft['total_bytes'] - now['total_bytes']) * daily)} a day",
                    f"{now['total_bytes']:,} → {aft['total_bytes']:,} bytes per full handshake at "
                    f"{int(daily):,} sessions a day", "raise session-resumption rates; size WAN links and the "
                                                      "terminator's NIC for the new peak")
        if clients in ("internet",) and leaf_change and leaf_change.get("new") and \
                ref.family(leaf_change["new"]) in ("ML-DSA", "SLH-DSA", "FN-DSA"):
            problem("running 24/7", "compatibility", "BLOCKER",
                    "public browsers cannot validate a post-quantum server certificate yet",
                    ECOSYSTEM["internet"], "keep the RSA/ECDSA chain for public clients (dual certificates); move "
                                           "key exchange to X25519MLKEM768 now — that is what browsers support")
        if kex_change and any(p in ("TLSv1", "TLSv1.1", "TLSv1.2") for p in app.get("protocols") or []) and \
                "TLSv1.3" not in (app.get("protocols") or []):
            problem("during migration", "compatibility", "BLOCKER", "TLS 1.3 is not enabled",
                    f"{app['name']} offers only {', '.join(app['protocols'])}; post-quantum key exchange exists only "
                    "as a TLS 1.3 group", "enable TLS 1.3 on the terminator before anything else")

    # ---- SSH --------------------------------------------------------------------- #
    ssh_peak = _num(w.get("daily_new_ssh_sessions"))
    if ssh_peak and any(u["protocol"] == "SSH" for u, r in changing):
        old = ref.spec("X25519")
        new = ref.spec("X25519MLKEM768")
        delta = new["client_share"] + new["server_share"] - old["client_share"] - old["server_share"]
        metric("network", "bytes per SSH key exchange", 64 + 500, 64 + 500 + delta, 64 + 500 + delta, "bytes",
               "REFERENCE", "mlkem768x25519-sha256 vs curve25519-sha256; negligible at "
                            f"{int(ssh_peak)} sessions a day")

    # ---- signatures the application creates ---------------------------------------- #
    sig_changes = [(u, r) for u, r in changing if u["role"] == "signature" and
                   u["purpose"].startswith(("application signing", "HSM key"))]
    per_day = _num(w.get("signatures_per_day"))
    if per_day and sig_changes:
        old_alg = sig_changes[0][0]["reference"]
        new_alg = sig_changes[0][1]["new"]
        old_s, new_s = _sig(old_alg), _sig(new_alg)
        years = _num(w.get("signature_retention_years")) or 0
        what = w.get("signed_artifact") or "signed record"
        metric("storage", f"signature size ({what})", old_s["signature"], old_s["signature"] + new_s["signature"],
               new_s["signature"], "bytes", "REFERENCE", "dual-signed during the parallel run")
        metric("storage", "new signature bytes per day", old_s["signature"] * per_day,
               (old_s["signature"] + new_s["signature"]) * per_day, new_s["signature"] * per_day, "bytes/day",
               "MODELLED", f"{int(per_day):,} signatures a day (capacity plan)", fmt="bytes")
        if years:
            today_total = old_s["signature"] * per_day * 365 * years
            after_total = new_s["signature"] * per_day * 365 * years
            during_total = today_total + new_s["signature"] * per_day * 30 * PARALLEL_MONTHS
            metric("storage", f"signature archive over the {years:g}-year retention", today_total, during_total,
                   after_total, "bytes", "MODELLED", "signature bytes only; the messages themselves are unchanged",
                   fmt="bytes")
            problem("running 24/7", "storage", "MEDIUM",
                    f"the signed-record archive grows to {_fmt_bytes(after_total)} of signatures",
                    f"{new_s['name']} signatures are {new_s['signature']:,} bytes vs {old_s['signature']} today, "
                    f"kept {years:g} years", "size the archive and its backups for the new signature size before "
                                             "dual signing starts")
        sign_peak = per_day * PEAK_FACTOR / 86400
        metric("performance", "signing CPU at peak", round(sign_peak / old_s["sign"], 4),
               round(sign_peak / old_s["sign"] + sign_peak / new_s["sign"], 4), round(sign_peak / new_s["sign"], 4),
               "cores", "MODELLED", f"{sign_peak:.1f} signatures/s at peak; HSM-held keys sign on the HSM instead")
    verifies = _num(w.get("verifications_per_day"))
    if verifies and sig_changes:
        old_s, new_s = _sig(sig_changes[0][0]["reference"]), _sig(sig_changes[0][1]["new"])
        vpeak = verifies * PEAK_FACTOR / 86400
        metric("performance", "verification CPU at peak", round(vpeak / old_s["verify"], 4),
               round(vpeak / old_s["verify"] + vpeak / new_s["verify"], 4), round(vpeak / new_s["verify"], 4),
               "cores", "MODELLED", f"{vpeak:.0f} verifications/s at peak")

    # ---- tokens (JWT) ------------------------------------------------------------------ #
    requests = _num(w.get("daily_requests"))
    if requests and sig_changes:
        old_s, new_s = _sig(sig_changes[0][0]["reference"]), _sig(sig_changes[0][1]["new"])
        b64 = lambda n: -(-n * 4 // 3)  # noqa: E731
        tok_now = JWT_BODY_BYTES + b64(old_s["signature"])
        tok_new = JWT_BODY_BYTES + b64(new_s["signature"])
        metric("network", "token size on every request", tok_now, tok_new, tok_new, "bytes", "REFERENCE",
               f"JWT body {JWT_BODY_BYTES} bytes + base64url signature")
        metric("network", "token bytes per day", tok_now * requests, tok_new * requests, tok_new * requests,
               "bytes/day", "MODELLED", f"{int(requests):,} requests a day carry the token", fmt="bytes")
        if w.get("token_transport") == "cookie" and tok_new > COOKIE_LIMIT_BYTES:
            problem("running 24/7", "compatibility", "BLOCKER",
                    f"the token no longer fits in a cookie ({tok_new:,} bytes > {COOKIE_LIMIT_BYTES})",
                    "browsers drop cookies over 4 KB, so customers are logged out on every request",
                    "move the token out of the cookie (server-side session / reference token) before switching "
                    "the signing algorithm")
        elif tok_new > 8192:
            problem("running 24/7", "network", "HIGH", "request headers exceed 8 KB",
                    "proxies and servers with default header limits (nginx large_client_header_buffers 8k) reject "
                    "the request", "raise header limits on every hop or use reference tokens")
    return {"application": app["name"], "clients": clients, "rtt_ms": rtt, "metrics": rows, "problems": problems}


# --------------------------------------------------------------------------- #
# the simulation
# --------------------------------------------------------------------------- #

def simulate_system_change(*, assets: Iterable[Mapping[str, Any]], relationships: Iterable[Mapping[str, Any]],
                           evidence: Iterable[Mapping[str, Any]], twin: Mapping[str, Any],
                           bom_set: Mapping[str, Any] | None, system: str, from_algo: str | None = None,
                           to_algo: str | None = None, companions: bool = True,
                           performance: Mapping[str, Mapping[str, Any]] | None = None,
                           now: datetime | None = None) -> dict[str, Any]:
    """One system, one algorithm change — or, without ``from_algo``/``to_algo``, the stack only."""
    relationships = [dict(r) for r in relationships]
    est = _Estate(assets, relationships, evidence)
    systems = {str(s["id"]): s for s in twin.get("systems") or []}
    sid = next((k for k, s in systems.items() if system in (k, s.get("name"))), None)
    if sid is None:
        lowered = str(system or "").strip().lower()
        sid = next((k for k, s in systems.items() if str(s.get("name") or "").lower() == lowered), None)
    if sid is None:
        raise LookupError(f"no system {system!r} in the twin")
    meta = systems[sid]
    source = str(from_algo or "").strip()
    target = str(to_algo or "").strip()
    if bool(source) != bool(target):
        raise ValueError("give both from_algo and to_algo, or neither")
    simulating = bool(source)
    if simulating and ref.family(target) is None:
        raise ValueError(f"unknown target algorithm {target!r}")
    today = (now or datetime.now(timezone.utc)).date()
    stack = _stack(est, sid, twin)
    names = {k: str(s.get("name") or k) for k, s in systems.items()}
    deps_out = [d for d in twin.get("dependencies") or [] if str(d["source"]) == sid and str(d["target"]) != sid]
    deps_in = [d for d in twin.get("dependencies") or [] if str(d["target"]) == sid and str(d["source"]) != sid]

    def dedupe_names(rows: list[Mapping[str, Any]], key: str) -> list[dict[str, Any]]:
        seen: dict[str, dict[str, Any]] = {}
        for d in rows:
            other = names.get(str(d[key]), str(d[key]))
            entry = seen.setdefault(other, {"system": other, "relations": [], "via": []})
            entry["relations"].append(f"{d.get('type')} ({str(d.get('provenance') or '').replace('_', ' ').lower()})")
            if d.get("via"):
                entry["via"].append(str(d["via"]))
        return list(seen.values())

    perf_by_host = {str(k).lower(): v for k, v in (performance or {}).items()}

    def perf_for(host: Mapping[str, Any]) -> Mapping[str, Any] | None:
        for key in (host.get("name"), host.get("fqdn")):
            if key and str(key).lower() in perf_by_host:
                return perf_by_host[str(key).lower()]
        return None

    for host in stack["hosts"]:
        sample = perf_for(host)
        if sample:
            def val(key: str) -> float | None:
                v = sample.get(key)
                return _num(v.get("value")) if isinstance(v, Mapping) else _num(v)
            host["live"] = {"cpu_pct": val("cpu_pct"), "ram_pct": val("ram_pct"), "load": val("load"),
                            "tls_handshake_ms": val("tls_handshake_ms"), "net_mbps": val("net_mbps"),
                            "state": sample.get("state"), "sampled_at": sample.get("sampled_at"),
                            "basis": "MEASURED"}

    vendor_rows = {}
    for v in twin.get("vendors") or []:
        if v.get("id") in (meta.get("vendor_ids") or []):
            vendor_rows[str(v.get("name"))] = v

    algorithms: dict[str, dict[str, Any]] = {}
    for app in stack["applications"]:
        for u in app["uses"]:
            row = algorithms.setdefault(u["algorithm"], {"algorithm": u["algorithm"], "family": u["family"],
                                                         "roles": set(), "applications": set(), "uses": 0,
                                                         "pqc": bool((ref.spec(u["reference"]) or {}).get("pqc"))})
            row["roles"].add(u["role"])
            row["applications"].add(app["name"])
            row["uses"] += 1
    algorithm_rows = sorted(({**r, "roles": sorted(r["roles"]), "applications": sorted(r["applications"])}
                             for r in algorithms.values()), key=lambda r: (-r["uses"], r["algorithm"]))
    families = sorted({r["family"] for r in algorithm_rows if r["family"]})

    base = {
        "schema": SCHEMA, "estate": twin.get("estate"),
        "system": {"id": sid, "name": meta.get("name"), "owner": meta.get("owner"),
                   "criticality": meta.get("criticality"), "business_service": meta.get("business_service"),
                   "environment": meta.get("environment"), "hosts": stack["hosts"],
                   "calls": dedupe_names(deps_out, "target"), "called_by": dedupe_names(deps_in, "source"),
                   "vendors": sorted(vendor_rows)},
        "applications": stack["applications"],
        "algorithms": algorithm_rows,
        "suggested_changes": _suggestions(algorithm_rows),
        "change": None, "mutates_nothing": True,
    }
    if not simulating:
        base["limits"] = ["the stack is what the agents observed and the approved mapping declares; an application "
                          "whose services were not seen running shows no runtime crypto"]
        return base

    source_family = ref.family(source)
    if source_family is None:
        raise ValueError(f"unknown source algorithm {source!r}")
    # ---- resolve every use ------------------------------------------------------------- #
    per_app: list[dict[str, Any]] = []
    all_resolved: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]] = []
    for app in stack["applications"]:
        resolved = [(u, _resolve(u, source_family, target, companions)) for u in app["uses"]]
        for u, r in resolved:
            u.update(change=r["state"], new_algorithm=r["new"], change_reason=r["why"])
            all_resolved.append((app, u, r))
        host = next((h for h in stack["hosts"] if h.get("name") == app["host"]), {})
        impact = _impact(app, resolved, target, host, perf_for(host))
        counts = {s: sum(1 for _, r in resolved if r["state"] == s) for s in USE_STATES}
        per_app.append({"application": app["name"], "counts": counts,
                        "in_change": counts["MOVES"] + counts["COMPANION"] + counts["NOT_COVERED"] > 0,
                        "impact": impact})
    moving = [(a, u, r) for a, u, r in all_resolved if r["state"] in ("MOVES", "COMPANION")]
    touched_apps = {a["name"] for a, u, r in all_resolved if r["state"] in ("MOVES", "COMPANION", "NOT_COVERED")}
    roles_needed: dict[str, set[str]] = {}
    for a, u, r in moving:
        roles_needed.setdefault(a["name"], set()).add(u["role"])

    updates: list[dict[str, Any]] = []

    def update(category: str, subject: str, current: str | None, required: str, why: str, severity: str,
               status: str, owner: str, phase: str, applications: Iterable[str] = (), basis: str = "OBSERVED",
               vendor: str | None = None, kind: str | None = None) -> None:
        key = (category, subject, required)
        for row in updates:
            if (row["category"], row["subject"], row["required"]) == key:
                for name in applications:
                    if name not in row["applications"]:
                        row["applications"].append(name)
                return
        updates.append({"category": category, "subject": subject, "kind": kind, "current": current,
                        "required": required, "why": why, "severity": severity, "status": status, "owner": owner,
                        "phase": phase, "applications": sorted(set(applications)), "basis": basis, "vendor": vendor})

    # ---- software ---------------------------------------------------------------------- #
    os_needed: dict[str, dict[str, Any]] = {}
    for app in stack["applications"]:
        roles = roles_needed.get(app["name"])
        if not roles:
            continue
        crypto_roles = roles - {"symmetric"} or roles
        for lib in app["libraries"]:
            support = LIBRARY_SUPPORT.get(lib["family"])
            for role in sorted(crypto_roles):
                if not support or role not in support:
                    update("software", lib["name"], lib.get("version"), f"confirm {ref.ROLE_LABEL[role]} support",
                           f"no release record for {lib['family']} — whether it can do the new algorithm is unknown",
                           "MEDIUM", "UNKNOWN", "application owner", "prepare", [app["name"]], "UNKNOWN",
                           lib.get("vendor"), "crypto library")
                    continue
                minimum, note = support[role]
                ok = _at_least(lib.get("version"), minimum)
                if ok:
                    continue
                if minimum is None:
                    others = [o["name"] for o in app["libraries"] if o is not lib and
                              (LIBRARY_SUPPORT.get(o["family"]) or {}).get(role, (None,))[0] is not None]
                    if others:
                        update("software", lib["name"], lib.get("version"),
                               f"move {ref.ROLE_LABEL[role]} off it — to {others[0]}",
                               note + f"; {', '.join(others)} on the same application can take it", "MEDIUM",
                               "REQUIRED", "application owner", "prepare", [app["name"]], "REFERENCE",
                               lib.get("vendor"), "crypto library")
                    else:
                        update("software", lib["name"], lib.get("version"),
                               "replace — no release supports it", note, "BLOCKER", "REQUIRED", "application owner",
                               "prepare", [app["name"]], "REFERENCE", lib.get("vendor"), "crypto library")
                else:
                    sev = "BLOCKER" if lib["family"] == "OpenSSL" and _ver(lib.get("version")) < (3,) else "HIGH"
                    update("software", lib["name"], lib.get("version"), f"{lib['family']} {minimum} or later", note,
                           sev, "REQUIRED", "platform engineering", "prepare", [app["name"]], "REFERENCE",
                           lib.get("vendor"), "crypto library")
                    if lib["family"] == "OpenSSL":
                        host = next((h for h in stack["hosts"] if h.get("name") == app["host"]), {})
                        os_id = str(host.get("os_id") or "").lower()
                        if os_id in OS_UPGRADE:
                            os_needed.setdefault(host.get("name"), {"host": host, "apps": set()})["apps"].add(app["name"])
        hsm_moves = [u for a, u, r in moving if a["name"] == app["name"] and u["component_type"] == "HSM"]
        for pkg in app["packages"]:
            key = next((k for k in PACKAGE_SUPPORT if str(pkg["name"]).startswith(k)), None)
            if not key:
                continue
            for role in sorted(crypto_roles):
                if role not in PACKAGE_SUPPORT[key]:
                    continue
                minimum, note = PACKAGE_SUPPORT[key][role]
                if minimum and not re.match(r"^\d", minimum):
                    update("software", f"{pkg['name']} {pkg.get('version') or ''}".strip(), pkg.get("version"),
                           "no change of its own — " + minimum, note, "INFO", "CHECK", "application owner",
                           "prepare", [app["name"]], "REFERENCE", pkg.get("vendor"), "application library")
                    continue
                ok = _at_least(pkg.get("version"), minimum)
                if ok:
                    continue
                if key == "payshield-client" and not hsm_moves:
                    continue
                # a library with no post-quantum release blocks the change only where this application
                # demonstrably produces that kind of signature (HSM-held keys, declared signing workload)
                produces = role != "signature" or bool(hsm_moves) or \
                    bool(_num((app.get("workload") or {}).get("signatures_per_day")))
                update("software", f"{pkg['name']} {pkg.get('version') or ''}".strip(), pkg.get("version"),
                       f"{key} {minimum}+" if minimum else "a release that supports it (none yet)",
                       note if produces or minimum else note + " — confirm whether this application signs with it",
                       "HIGH" if minimum or not produces else "BLOCKER", "REQUIRED" if minimum else "UNKNOWN",
                       "application owner" if minimum else "vendor", "prepare", [app["name"]], "REFERENCE",
                       pkg.get("vendor"), "application library")
        app_moves = [(u, r) for a, u, r in moving if a["name"] == app["name"]]
        for svc in app["services"]:
            support = SERVICE_SUPPORT.get(svc)
            if not support:
                continue
            for role in sorted(crypto_roles):
                if role not in support:
                    continue
                role_moves = [u for u, r in app_moves if u["role"] == role]
                if not role_moves:
                    continue
                ssh_moves = [u for u in role_moves if u["protocol"] == "SSH"]
                minimum, change = support[role]
                if svc == "sshd":
                    if not ssh_moves:
                        continue
                    if role == "signature":
                        update("software", f"sshd on {app['host']}", None, "keep Ed25519 host keys; no PQ option",
                               change, "HIGH", "UNKNOWN", "system administrators", "prepare", [app["name"]],
                               "REFERENCE", None, "service")
                        continue
                elif svc in ("nginx", "postgres") and not [u for u in role_moves if u["protocol"] != "SSH"]:
                    continue
                server_pkg = {"postgres": ("postgresql", "postgres"), "nginx": ("nginx",),
                              "sshd": ("openssh", "openssh-server")}.get(svc, (svc,))
                version = next((p.get("version") for a2 in stack["applications"] if a2["host"] == app["host"]
                                for p in a2["packages"] if str(p.get("ecosystem") or "").lower() not in
                                ("maven", "npm", "pypi") and str(p["name"]).lower().split("-")[0] in server_pkg
                                and str(p["name"]).lower().startswith(server_pkg)), None)
                needs = bool(minimum) and _at_least(version, minimum) is False
                update("software", f"{svc} configuration on {app['host']}", version,
                       f"{svc} {minimum}+ — {change}" if needs else change,
                       f"{svc} must be told to offer the new algorithm"
                       + (f"; {version} is older than {minimum}" if needs else ""),
                       "HIGH" if needs else "MEDIUM", "REQUIRED", "platform engineering", "parallel run",
                       [app["name"]], "REFERENCE", None, "service")
        if any(p["name"].startswith(("ibank-", "core-ledger", "teller-", "alliance-")) for p in app["packages"]):
            inhouse = [p["name"] for p in app["packages"] if p["name"].startswith(("ibank-", "core-ledger", "teller-"))]
            if inhouse:
                update("software", ", ".join(inhouse), None, "code change + regression test",
                       "in-house code names algorithms in keystores, signing calls and TLS settings; every one must "
                       "take the new name", "MEDIUM", "REQUIRED", "application owner", "prepare", [app["name"]],
                       "OBSERVED", None, "in-house application")
    for host_name, entry in os_needed.items():
        host = entry["host"]
        version, note = OS_UPGRADE[str(host.get("os_id")).lower()]
        eol_os = str(host.get("os_id")) == "debian" and _ver(host.get("os_version")) < (11,)
        update("software", f"operating system on {host_name}", host.get("os"),
               f"{str(host.get('os_id')).title()} {version}", note + ("; the current release is end of life" if eol_os
                                                                      else ""),
               "BLOCKER" if eol_os else "HIGH", "REQUIRED", "platform engineering", "prepare", entry["apps"],
               "OBSERVED", None, "operating system")

    # ---- hardware ---------------------------------------------------------------------- #
    seen_hsm: set[str] = set()
    for app in stack["applications"]:
        for hsm in app["hsms"]:
            moving_slots = [(u, r) for a, u, r in moving if a["name"] == app["name"] and u["component_type"] == "HSM"]
            new_algs = sorted({str(r["new"]) for u, r in moving_slots})
            if not new_algs or hsm["id"] in seen_hsm:
                continue
            seen_hsm.add(hsm["id"])
            caps = [str(c) for c in hsm.get("supported_algorithms") or []]
            missing = [a for a in new_algs if not any(ref.family(c) == ref.family(a) for c in caps)]
            if missing and caps:
                update("hardware", hsm["name"], f"firmware {hsm.get('firmware')}",
                       f"firmware or device that implements {', '.join(missing)}",
                       f"the HSM's declared mechanisms are {', '.join(caps)} — none is {', '.join(missing)}; keys that "
                       "live in the HSM cannot move until it can hold them", "BLOCKER", "REQUIRED",
                       "key custodians + HSM vendor", "prepare",
                       [a["name"] for a in stack["applications"] if any(h["id"] == hsm["id"] for h in a["hsms"])],
                       "VENDOR_DECLARED", hsm.get("vendor"), "HSM")
            elif missing:
                update("hardware", hsm["name"], f"firmware {hsm.get('firmware')}",
                       f"confirm support for {', '.join(missing)}", "the HSM reports no mechanism list",
                       "HIGH", "UNKNOWN", "key custodians", "prepare", [app["name"]], "UNKNOWN", hsm.get("vendor"), "HSM")
            if moving_slots:
                update("hardware", f"{hsm['name']} key slots", f"{len(hsm.get('slots') or [])} slots in use",
                       f"{len(moving_slots)} new slot(s) for the parallel run, then retire the old ones",
                       "; ".join(f"{u['component']} ({u['algorithm']}) → {r['new']}" for u, r in moving_slots),
                       "MEDIUM", "REQUIRED", "key custodians", "parallel run", [app["name"]], "OBSERVED",
                       hsm.get("vendor"), "HSM")
    hsm_capacity = _hsm_capacity(est, stack, moving)
    for row in hsm_capacity:
        if row["touched"] and row["during_share"] is not None and row["during_share"] >= HSM_HIGH_SHARE:
            update("hardware", f"{row['hsm']} throughput", f"{row['today_ops']:.0f}/{row['licensed']:.0f} ops/s at peak",
                   "a higher performance licence or a second HSM for the parallel run",
                   f"dual signing pushes the peak to {row['during_ops']:.0f} ops/s — {row['during_share']:.0%} of "
                   f"the licensed {row['licensed']:.0f}", "HIGH", "REQUIRED", "key custodians", "parallel run",
                   row["applications"], "DECLARED", row.get("vendor"), "HSM")
    for host in stack["hosts"]:
        apps_here = [a["name"] for a in stack["applications"] if a["host"] == host.get("name") and
                     a["name"] in touched_apps]
        if not apps_here:
            continue
        eol = host.get("end_of_life")
        if eol and str(eol) <= today.isoformat():
            update("hardware", host.get("platform") or host.get("name"), f"end of life {eol}",
                   "replace the server before or with the migration",
                   f"the platform under {host.get('name')} is past end of life"
                   + (f" and {str(host.get('warranty_state')).replace('_', ' ').lower()}" if host.get("warranty_state")
                      else "") + " — an OS upgrade for the new crypto has no supported hardware to land on",
                   "HIGH", "REQUIRED", "infrastructure", "prepare", apps_here, "IMPORTED", None, "server")
        elif eol and str(eol) <= date(today.year + 2, today.month, min(today.day, 28)).isoformat():
            update("hardware", host.get("platform") or host.get("name"), f"end of life {eol}",
                   "plan the refresh into the migration window",
                   "the server reaches end of life inside a typical migration programme", "MEDIUM", "CHECK",
                   "infrastructure", "prepare", apps_here, "IMPORTED", None, "server")

    # ---- network ---------------------------------------------------------------------- #
    for app in stack["applications"]:
        kex_moves = [(u, r) for a, u, r in moving if a["name"] == app["name"] and u["role"] == "key_establishment"]
        sig_moves = [(u, r) for a, u, r in moving if a["name"] == app["name"] and
                     u["purpose"] == "TLS server certificate"]
        clients = str((app.get("workload") or {}).get("clients") or "datacenter")
        public = [e for e in app["listens"] if "127.0.0.1" not in (e.get("bind") or [])]
        if kex_moves and any("TLS" in str(u["protocol"]) for u, _ in kex_moves):
            for ep in public or app["listens"]:
                tls13 = "TLSv1.3" in app["protocols"]
                update("network", f"{ep['name']} ({app['name']})",
                       ", ".join(app["protocols"]) or "TLS (library defaults)",
                       "TLS 1.3 with X25519MLKEM768 offered first, the old group kept for old clients",
                       ("post-quantum key exchange exists only as a TLS 1.3 group" if not tls13 else
                        "the endpoint already speaks TLS 1.3; the hybrid group must be added") +
                       f" — {ECOSYSTEM.get(clients, '')}", "BLOCKER" if not tls13 else "MEDIUM", "REQUIRED",
                       "platform engineering", "parallel run", [app["name"]], "CONFIGURED", None, "endpoint")
            if clients != "datacenter":
                update("network", f"middleboxes in front of {app['name']}", None,
                       "pass a multi-packet ClientHello (firewall, WAF, IDS, load balancer)",
                       "the hybrid ClientHello is ~1.5 KB and spans two packets; devices that parse it from one "
                       "packet drop it", "HIGH", "CHECK", "network security", "prepare", [app["name"]], "REFERENCE")
        if kex_moves and any(u["protocol"] == "SSH" for u, _ in kex_moves):
            update("network", f"SSH clients of {app['name']}", None, "OpenSSH 9.9+ on admin workstations and jump hosts",
                   "a client without mlkem768x25519-sha256 falls back to the old key exchange or fails once it is "
                   "removed", "MEDIUM", "REQUIRED", "system administrators", "parallel run", [app["name"]], "REFERENCE")
        if sig_moves:
            for u, r in sig_moves:
                update("network", f"{u['component']} served by {app['name']}", u["algorithm"],
                       f"dual certificates: {u['algorithm']} for old clients, {r['new']} for capable ones",
                       ECOSYSTEM.get(clients, ""), "BLOCKER" if clients == "internet" else "HIGH",
                       "REQUIRED" if clients != "internet" else "UNKNOWN", "PKI + platform engineering",
                       "parallel run", [app["name"]], "OBSERVED")
        if (kex_moves or sig_moves) and app["peers"]:
            for peer in app["peers"]:
                other = _system_of_endpoint(est, peer, names)
                update("network", f"{app['name']} → {peer['name']}", None,
                       f"the peer ({other or 'outside the twin'}) must accept the new algorithm before this side "
                       "drops the old one", "an outbound connection this system opens; the far end decides what is "
                       "negotiated", "MEDIUM", "CHECK", "both owners", "parallel run", [app["name"]],
                       "RUNTIME_OBSERVATION")

    # ---- dependencies ------------------------------------------------------------------ #
    impact = None
    if bom_set is not None:
        impact = simulate_bom_impact(bom_set, twin, relationships, from_algo=source, to_algo=target,
                                     systems=[sid], now=now)
        for conn in impact.get("connections") or []:
            if sid not in (conn.get("caller_id"), conn.get("provider_id")):
                continue
            if conn.get("status") in (None, "NOT_AFFECTED"):
                continue
            other = conn["provider"] if conn.get("caller_id") == sid else conn["caller"]
            direction = "calls" if conn.get("caller_id") == sid else "is called by"
            update("dependencies", f"{meta.get('name')} {direction} {other}",
                   str(conn.get("status")).replace("_", " ").lower(), conn.get("action") or "coordinate the change",
                   (conn.get("effect_on_caller") if conn.get("caller_id") != sid else conn.get("effect_on_provider"))
                   or "", conn.get("severity") or "MEDIUM", "REQUIRED", f"{meta.get('name')} + {other} owners",
                   "parallel run", [], str(conn.get("provenance") or "OBSERVED"))
    # shared certificate authorities
    ca_hits: dict[str, set[str]] = {}
    for a, u, r in moving:
        if u["owner"].startswith("PKI"):
            issuer = u["purpose"].replace("certificate signature by ", "") if u["purpose"].startswith("certificate signature") \
                else u["component"]
            ca_hits.setdefault(issuer, set()).add(a["name"])
    for issuer, apps in ca_hits.items():
        others = sorted({names.get(str(s)) for c in twin.get("certificates") or []
                         if issuer and issuer in str(c.get("issuer") or "") + str(c.get("subject") or "")
                         for s in (twin.get("certificate_usages") or {}).get(str(c.get("fingerprint_sha256")), [])
                         if str(s) != sid and names.get(str(s))})
        update("dependencies", f"certificate authority {issuer}", "issues classical certificates",
               f"a {target if 'signature' in ref.roles_of(target) else ref.COMPANION['signature']}-capable issuing chain"
               " (new or hybrid CA) before any certificate is reissued",
               "certificates of this system are signed by it" + (f"; it also issues for {', '.join(others)}, which "
                                                                  "must trust the new chain first" if others else ""),
               "HIGH", "REQUIRED", "PKI team", "prepare", apps, "OBSERVED")
    # shared HSM
    for app in stack["applications"]:
        for hsm in app["hsms"]:
            users = sorted({names.get(str(s)) for s in (twin.get("system_members") and
                            [k for k, members in (twin.get("system_members") or {}).items() if hsm["id"] in members])
                            or [] if str(s) != sid and names.get(str(s))})
            if users and any(a["name"] == app["name"] for a, u, r in moving):
                update("dependencies", f"shared HSM {hsm['name']}", f"shared with {', '.join(users)}",
                       "schedule firmware, slots and load with every system on the device",
                       "a firmware upgrade or a capacity change on the HSM is a change for all of them", "MEDIUM",
                       "REQUIRED", "key custodians", "prepare", [app["name"]], "OBSERVED")
    # clients outside the twin
    for app in stack["applications"]:
        clients = str((app.get("workload") or {}).get("clients") or "")
        if app["name"] in touched_apps and clients and clients != "datacenter":
            update("dependencies", f"{clients} clients of {app['name']}", None,
                   "confirm the clients' TLS stacks support the new algorithm", ECOSYSTEM.get(clients, ""),
                   "HIGH" if clients in ("internet", "partner") else "MEDIUM", "CHECK", "channel owner", "parallel run",
                   [app["name"]], "DECLARED")

    # ---- vendors ------------------------------------------------------------------------ #
    vendor_updates: dict[str, list[dict[str, Any]]] = {}
    for row in updates:
        if row.get("vendor"):
            vendor_updates.setdefault(str(row["vendor"]), []).append(row)
    for vendor, rows in sorted(vendor_updates.items()):
        info = _vendor_info(est, vendor, vendor_rows)
        worst = min(rows, key=lambda r: _SEV_RANK[r["severity"]])["severity"]
        contract = info.get("contract_state")
        deliver = sorted({f"{r['subject']}: {r['required']}" for r in rows})
        why = f"supplies {len(rows)} component(s) this change needs updated"
        if contract in (None, "NONE_ON_RECORD"):
            why += "; no support contract on record — the bank carries the upgrade itself"
        elif contract == "EXPIRED":
            why += "; the contract has expired"
        elif contract == "COMMUNITY":
            why += "; community-supported (no vendor SLA)"
        update("vendors", vendor, f"contract {str(contract or 'none on record').replace('_', ' ').lower()}"
               + (f" until {info['contract_end']}" if info.get("contract_end") else ""),
               "; ".join(deliver[:4]) + (f" (+{len(deliver) - 4} more)" if len(deliver) > 4 else ""), why,
               worst if contract not in (None, "NONE_ON_RECORD", "EXPIRED") else
               ("BLOCKER" if worst == "BLOCKER" else "HIGH"), "REQUIRED", "vendor management", "prepare",
               sorted({a for r in rows for a in r["applications"]}), "DECLARED", vendor, "vendor")
        end = info.get("contract_end")
        if end and str(end) < date(today.year + 1, today.month, min(today.day, 28)).isoformat():
            update("vendors", f"{vendor} contract", f"ends {end}", "renew to cover the migration window",
                   "the contract ends before a typical migration completes", "MEDIUM", "REQUIRED",
                   "vendor management", "prepare", sorted({a for r in rows for a in r["applications"]}), "IMPORTED",
                   vendor, "contract")

    updates.sort(key=lambda r: (CATEGORIES.index(r["category"]), _SEV_RANK[r["severity"]], r["subject"]))
    by_category = {c: [u for u in updates if u["category"] == c] for c in CATEGORIES}
    problems = [p for row in per_app if row["impact"] for p in row["impact"]["problems"]]
    for row in hsm_capacity:
        if row["touched"] and row["during_share"] is not None and row["during_share"] >= HSM_WATCH_SHARE:
            problems.append({"phase": "during migration", "area": "hsm",
                             "severity": "HIGH" if row["during_share"] >= HSM_HIGH_SHARE else "MEDIUM",
                             "title": f"{row['hsm']} at {row['during_share']:.0%} of its licensed throughput",
                             "detail": f"{row['today_ops']:.0f} ops/s today; dual signing adds "
                                       f"{row['during_ops'] - row['today_ops']:.0f} ops/s at peak",
                             "action": "raise the licence or add a device before dual signing" if row["during_share"]
                             >= HSM_HIGH_SHARE else "little headroom for bursts or a failed-over peer — "
                                                    "plan capacity before dual signing", "application": None})
    for row in updates:
        if row["severity"] == "BLOCKER" and row["category"] in ("software", "hardware"):
            problems.append({"phase": "before migration", "area": row["category"], "severity": "BLOCKER",
                             "title": f"{row['subject']}: {row['required']}", "detail": row["why"],
                             "action": row["required"], "application": ", ".join(row["applications"]) or None})
    problems.sort(key=lambda p: (_SEV_RANK[p["severity"]], p["phase"], p["title"]))
    uses_out = [{"application": a["name"], **{k: v for k, v in u.items()}} for a, u, r in all_resolved
                if r["state"] != "UNCHANGED"]
    counts = {s: sum(1 for _, _, r in all_resolved if r["state"] == s) for s in USE_STATES}
    blockers = sum(1 for u in updates if u["severity"] == "BLOCKER") + \
        sum(1 for p in problems if p["severity"] == "BLOCKER" and p["phase"] != "before migration")
    verdict = ("BLOCKED" if blockers else "READY_WITH_UPDATES" if updates else
               "NOTHING_TO_CHANGE" if not counts["MOVES"] + counts["COMPANION"] else "READY")
    headline = (f"{meta.get('name')}: {counts['MOVES']} use(s) move to {target}"
                + (f", {counts['COMPANION']} need the companion change" if counts["COMPANION"] else "")
                + (f", {counts['NOT_COVERED']} are not covered" if counts["NOT_COVERED"] else "")
                + f" across {len(touched_apps)} application(s); {len(updates)} required update(s), "
                  f"{blockers} blocker(s)")
    if not counts["MOVES"] + counts["COMPANION"] + counts["NOT_COVERED"]:
        headline = f"{meta.get('name')} does not use {source}; nothing in this system changes"
    base.update({
        "change": {"from_algo": source, "to_algo": target, "source_family": source_family,
                   "target": ref.spec(target), "target_roles": list(ref.roles_of(target)), "companions": companions,
                   "companion_for": {r: c for r, c in ref.COMPANION.items() if r not in ref.roles_of(target)}},
        "verdict": verdict, "headline": headline, "use_counts": counts,
        "uses": uses_out,
        "required_updates": by_category,
        "update_counts": {c: len(v) for c, v in by_category.items()},
        "severity_counts": {s: sum(1 for u in updates if u["severity"] == s) for s in SEVERITIES},
        "problem_counts": {s: sum(1 for p in problems if p["severity"] == s) for s in SEVERITIES},
        "blockers": blockers,
        "impact": {"applications": [r["impact"] for r in per_app if r["impact"]], "hsm": hsm_capacity,
                   "assumptions": ASSUMPTIONS},
        "problems": problems,
        "phases": _phases(by_category, target),
        "application_summary": [{k: v for k, v in r.items() if k != "impact"} for r in per_app],
        "connections": [c for c in (impact or {}).get("connections") or []
                        if sid in (c.get("caller_id"), c.get("provider_id"))],
        "ripple": (impact or {}).get("ripple") or [],
        "limits": sorted(set([
            "uses come from the agents' evidence and the approved mapping; crypto inside an application's own code "
            "that no configuration, certificate or key file shows is not visible",
            "release facts (which version first supports an algorithm) are reference knowledge as of 2026 — confirm "
            "with each vendor",
            "workload figures are the bank's declared capacity plan, not measured traffic",
            "algorithm speeds are reference figures, not measured on these servers",
        ] + list((impact or {}).get("unknowns") or [])[:6])),
    })
    return base


def _system_of_endpoint(est: _Estate, peer: Mapping[str, Any], names: Mapping[str, str]) -> str | None:
    host_ip = str(peer.get("host") or "")
    for aid, asset in est.assets.items():
        if asset.get("type") == "HOST" and host_ip in (asset.get("attributes") or {}).get("ip_addresses", []):
            for system in est.objs(aid, "part_of", "SYSTEM"):
                return names.get(system, est.name(system))
    return None


def _vendor_info(est: _Estate, vendor: str, twin_vendors: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    row = dict(twin_vendors.get(vendor) or {})
    if not row:
        for aid, asset in est.assets.items():
            if asset.get("type") == "VENDOR" and (asset.get("identity") or {}).get("name") == vendor:
                state = est.fact(aid, "contract_state")
                if state:
                    row = {"contract_state": state, "contract_end": est.fact(aid, "end")}
                    break
    return row


def _hsm_capacity(est: _Estate, stack: Mapping[str, Any], moving: list) -> list[dict[str, Any]]:
    """Peak host commands on each HSM the system uses, from every application on the estate that uses it."""
    out = []
    hsms = {h["id"]: h for a in stack["applications"] for h in a["hsms"]}
    for hid, hsm in hsms.items():
        licensed = hsm.get("licensed_ops")
        users = est.subs(hid, "uses_hsm", "SERVICE")
        apps: dict[str, dict[str, Any]] = {}
        for svc in users:
            for app in est.objs(svc, "part_of", "APPLICATION"):
                w = est.fact(app, "workload") or {}
                apps[est.name(app)] = dict(w)
        today_ops = sum(_num(w.get("hsm_operations_per_second_peak")) or 0 for w in apps.values())
        owners: set[str] = set()
        for a, u, r in moving:
            if u["component_type"] == "HSM" and u.get("asset_id") == hid:
                owners.add(str(u.get("slot_owner") or a["name"]))
        dual = sum((_num(apps.get(o, {}).get("signatures_per_day")) or 0) * PEAK_FACTOR / 86400 for o in owners)
        during_ops = today_ops + dual
        out.append({"hsm": hsm["name"], "hsm_id": hid, "vendor": hsm.get("vendor"), "licensed": licensed,
                    "today_ops": today_ops, "during_ops": during_ops, "after_ops": today_ops,
                    "today_share": round(today_ops / licensed, 3) if licensed else None,
                    "during_share": round(during_ops / licensed, 3) if licensed else None,
                    "applications": sorted(apps), "basis": "DECLARED", "touched": bool(owners),
                    "moving_key_owners": sorted(owners),
                    "note": "peak host commands from every application's capacity plan; dual signing counts the "
                            "new signature on top of the old one"})
    return out


def _phases(by_category: Mapping[str, list[dict[str, Any]]], target: str) -> list[dict[str, Any]]:
    rows = [u for c in CATEGORIES for u in by_category.get(c) or []]
    out = []
    for phase in PHASES:
        items = [u for u in rows if u["phase"] == phase]
        out.append({"phase": phase, "count": len(items),
                    "blockers": sum(1 for u in items if u["severity"] == "BLOCKER"),
                    "steps": [f"{u['subject']}: {u['required']}" for u in items][:12]})
    out[2]["steps"] = out[2]["steps"] or [f"switch every peer to prefer {target}; watch handshake failures and "
                                          "latency against the parallel-run baseline"]
    out[3]["steps"] = out[3]["steps"] or ["remove the old algorithm from configurations, retire old certificates "
                                          "and HSM slots, archive the evidence"]
    return out


def _suggestions(algorithm_rows: list[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Changes worth simulating for this system, from the algorithms it actually runs."""
    out: list[dict[str, Any]] = []
    fams = {r["family"]: r for r in algorithm_rows if r["family"]}

    def add(src: str, dst: str, label: str, why: str) -> None:
        if not any(s["from_algo"] == src and s["to_algo"] == dst for s in out):
            out.append({"from_algo": src, "to_algo": dst, "label": label, "why": why})

    if "RSA" in fams:
        roles = set(fams["RSA"]["roles"])
        add("RSA", "ML-KEM-768", "RSA → ML-KEM-768",
            "replaces RSA key transport; RSA signatures need the ML-DSA companion" if "signature" in roles
            else "replaces RSA key transport")
        if "signature" in roles:
            add("RSA", "ML-DSA-65", "RSA → ML-DSA-65", "certificates, token and message signatures")
    if "ECDH" in fams or "DH" in fams:
        add("ECDH" if "ECDH" in fams else "DH", "X25519MLKEM768", "ECDHE → X25519MLKEM768 (hybrid)",
            "post-quantum key exchange on every TLS/SSH channel — the harvest-now-decrypt-later fix")
    if "ECDSA" in fams:
        add("ECDSA", "ML-DSA-65", "ECDSA → ML-DSA-65", "ECDSA certificates and signatures")
    if "EdDSA" in fams:
        add("Ed25519", "ML-DSA-65", "Ed25519 → ML-DSA-65", "SSH host keys and Ed25519 signatures")
    if "3DES" in fams:
        add("3DES", "AES-256", "3DES → AES-256", "HSM keys and legacy ciphers (Sweet32, NIST-disallowed)")
    return out


__all__ = ["SCHEMA", "simulate_system_change", "ASSUMPTIONS"]
