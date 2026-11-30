"""The seven Meridian Bank sandbox servers as complete on-disk hosts, without Docker.

``sandbox/docker-compose.sandbox.yml`` runs the bank as containers and puts a Cryptava agent
next to each one. Where Docker is not available (CI, a laptop demo, the Arena workspace),
this module builds the same seven servers as directory trees — ``root/`` (filesystem),
``proc/`` and ``sys/`` — that the real agent reads exactly as it reads a live host
(``cryptava`` config keys ``root``, ``proc``, ``sys``).

Each server is built from the sandbox's own material and carries its own stack, so the
Digital Twin and the TechBOM can tell the systems apart:

==================  ===========================================================================
SWIFT Gateway       swift-gateway: Debian 12, OpenSSL 3.0, nginx (RSA-3072, ECDHE-RSA),
                    SWIFT Alliance Access on OpenJDK 17 (BouncyCastle 1.78, XML-DSig, IBM MQ),
                    SWIFTNet PKI RSA-2048 certificates, ISO 20022 signing; calls Core Banking
                    and the Payment HSM. payments-bastion: OpenSSH jump host with RSA / ECDSA /
                    Ed25519 host keys and SHA-1 key exchange still enabled.
Internet Banking    Alpine 3.20, OpenSSL 3.3, nginx (RSA-2048), OIDC on OpenJDK 21
                    (Keycloak, Nimbus JOSE, RS256 token signing); calls Core Banking.
Mobile Banking API  Alpine 3.20, OpenSSL 3.3, nginx (ECDSA P-256), device binding service on
                    libsodium (Ed25519 / X25519); calls Core Banking.
Core Banking        Alpine 3.20, PostgreSQL 15 with TLS (RSA-2048), Core Ledger on OpenJDK 11
                    (BouncyCastle 1.70, no PQC), payShield client; calls the Payment HSM.
Payment HSM         payShield 10K simulator: admin TLS (RSA-2048) and the host command port.
Branch Banking      Debian 10 (OpenSSL 1.1.1, end of life), nginx with TLS 1.0 and an RSA-1024
                    certificate, Java 8 teller gateway (BouncyCastle 1.60), SSH with ssh-rsa.
==================  ===========================================================================

Certificates are real X.509 (``cryptography``) under a Meridian root → issuing CA hierarchy
and a SWIFTNet PKI CA; SSH host keys are real OpenSSH public keys. Private keys are never
written in usable form (the agent never reads them anyway). The build is idempotent: an
existing certificate or key is reused, so rebuilding does not churn the estate.

Hardware identity, vendor contracts and support dates come from the CMDB records in
``sandbox/cryptava/<server>.json`` — the same files the Docker agents mount.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import shutil
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa
from cryptography.x509.oid import NameOID

SANDBOX = Path(__file__).resolve().parents[1]
NGINX_CONF = SANDBOX / "estate" / "nginx"
SSHD_BASTION = SANDBOX / "estate" / "ssh-bastion" / "sshd_config"
CMDB = SANDBOX / "cryptava"
ESTATE = SANDBOX / "estate"

# --------------------------------------------------------------------------- #
# operating systems and their crypto libraries
# --------------------------------------------------------------------------- #

OS = {
    "alpine-3.20": {
        "os_release": 'PRETTY_NAME="Alpine Linux v3.20"\nNAME="Alpine Linux"\nID=alpine\nVERSION_ID=3.20.3\n',
        "kernel": "6.6.58-0-lts", "pkgdb": "apk", "libdir": "/usr/lib",
        "openssl": ("3.3.2-r0", "libssl.so.3", "libcrypto.so.3", "libssl3", "libcrypto3"),
    },
    "debian-12": {
        "os_release": 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\nID=debian\n',
        "kernel": "6.1.0-28-amd64", "pkgdb": "dpkg", "libdir": "/usr/lib/x86_64-linux-gnu",
        "openssl": ("3.0.15-1~deb12u1", "libssl.so.3", "libcrypto.so.3", "libssl3", "libssl3"),
    },
    "debian-10": {
        "os_release": 'PRETTY_NAME="Debian GNU/Linux 10 (buster)"\nNAME="Debian GNU/Linux"\nVERSION_ID="10"\nID=debian\n',
        "kernel": "4.19.0-27-amd64", "pkgdb": "dpkg", "libdir": "/usr/lib/x86_64-linux-gnu",
        "openssl": ("1.1.1n-0+deb10u6", "libssl.so.1.1", "libcrypto.so.1.1", "libssl1.1", "libssl1.1"),
    },
}

CPU = {
    "icelake-6338": ("Intel(R) Xeon(R) Gold 6338 CPU @ 2.00GHz",
                     "fpu sse2 ssse3 sse4_2 aes pclmulqdq rdrand rdseed sha_ni avx avx2 avx512f avx512bw vaes vpclmulqdq"),
    "icelake-6348": ("Intel(R) Xeon(R) Gold 6348 CPU @ 2.60GHz",
                     "fpu sse2 ssse3 sse4_2 aes pclmulqdq rdrand rdseed sha_ni avx avx2 avx512f avx512bw vaes vpclmulqdq"),
    "broadwell-2620v4": ("Intel(R) Xeon(R) CPU E5-2620 v4 @ 2.10GHz",
                         "fpu sse2 ssse3 sse4_2 aes pclmulqdq rdrand avx avx2"),
}

# --------------------------------------------------------------------------- #
# the seven servers
# --------------------------------------------------------------------------- #

HSM_IP, CORE_IP = "10.210.0.6", "10.210.0.7"

PROFILES: dict[str, dict[str, Any]] = {
    "swift-gateway": {
        "ip": "10.210.0.4", "fqdn": "swift-gateway.bank.sandbox", "os": "debian-12", "cmdb": "swift-gateway.json",
        "cpu": "icelake-6338", "cores": 8, "nic": ("0x14e4", "0x16d7", 25000), "tpm": True,
        "applications": [{"name": "SWIFT Alliance Access", "services": ["java"]},
                         {"name": "Alliance Web Platform", "services": ["nginx"]}],
        "packages": [("nginx", "1.22.1-9"), ("openssh-server", "1:9.2p1-2+deb12u3"),
                     ("openjdk-17-jre-headless", "17.0.13+11-2~deb12u1"), ("ca-certificates", "20230311")],
        "java": ("java-17-openjdk-amd64", "17", "/usr/lib/jvm/java-17-openjdk-amd64/conf/security/java.security",
                 "jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, DTLSv1.0, RC4, DES, MD5withRSA, DH keySize < 1024, "
                 "EC keySize < 224, 3DES_EDE_CBC, anon, NULL\n"
                 "jdk.certpath.disabledAlgorithms=MD2, MD5, SHA1 jdkCA & usage TLSServer, RSA keySize < 1024\n"),
        "jars": ("/opt/swift/alliance/lib", ["alliance-access-7.7.50", "bcprov-jdk18on-1.78.1", "bcpkix-jdk18on-1.78.1",
                                            "com.ibm.mq.allclient-9.3.4.1", "xmlsec-2.3.4", "jackson-databind-2.15.3"]),
        "certs": [
            ("nginx", "/etc/nginx/tls/swift-gateway.crt", "swift-gateway.bank.sandbox", ("rsa", 3072), "issuing", 365),
            ("java", "/opt/swift/alliance/pki/swiftnet-lau.crt", "o=mrdnbank,o=swift", ("rsa", 2048), "swift", 730),
            ("java", "/opt/swift/alliance/pki/iso20022-signing.crt", "ISO 20022 message signing (Meridian)",
             ("rsa", 2048), "issuing", 730),
        ],
        "nginx": "swift-gateway.conf",
        "sshd": {"keys": [("ed25519", None)], "config": "Port 22\nHostKey /etc/ssh/ssh_host_ed25519_key\n"
                 "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\nCiphers aes256-gcm@openssh.com,aes128-ctr\n"
                 "MACs hmac-sha2-256-etm@openssh.com\nPasswordAuthentication no\n"},
        "processes": [
            ("nginx", "/usr/sbin/nginx", 33, ["ssl", "crypto"], [443], []),
            ("java", "/usr/lib/jvm/java-17-openjdk-amd64/bin/java", 1001, ["jvm", "crypto"], [48002],
             [(CORE_IP, 8443), (HSM_IP, 1500)]),
            ("sshd", "/usr/sbin/sshd", 0, ["crypto"], [22], []),
        ],
        "hsm_client": "swift-alliance",
    },
    "payments-bastion": {
        "ip": "10.210.0.8", "fqdn": "payments-bastion.bank.sandbox", "os": "alpine-3.20", "cmdb": "payments-bastion.json",
        "cpu": "icelake-6338", "cores": 2, "nic": ("0x15ad", "0x07b0", 10000), "tpm": False,
        "applications": [{"name": "Payments Jump Host", "services": ["sshd"]}],
        "packages": [("openssh-server", "9.7_p1-r4"), ("openssh-keygen", "9.7_p1-r4")],
        "sshd": {"keys": [("rsa", 3072), ("ecdsa", 256), ("ed25519", None)], "config_file": SSHD_BASTION},
        "processes": [("sshd", "/usr/sbin/sshd", 0, ["crypto"], [22], [("10.210.0.4", 22)])],
    },
    "internet-banking": {
        "ip": "10.210.0.2", "fqdn": "internet-banking.bank.sandbox", "os": "alpine-3.20", "cmdb": "internet-banking.json",
        "cpu": "icelake-6338", "cores": 4, "nic": ("0x15ad", "0x07b0", 10000), "tpm": False,
        "applications": [{"name": "Internet Banking Web", "services": ["nginx"]},
                         {"name": "Customer Authentication (OIDC)", "services": ["java"]}],
        "packages": [("nginx", "1.26.2-r0"), ("openjdk21-jre-headless", "21.0.5_p11-r0"), ("ca-certificates", "20240705-r0")],
        "java": ("java-21-openjdk", "21", "/usr/lib/jvm/java-21-openjdk/conf/security/java.security",
                 "jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, DTLSv1.0, RC4, DES, MD5withRSA, DH keySize < 1024, "
                 "EC keySize < 224, 3DES_EDE_CBC, anon, NULL, ECDH\n"
                 "jdk.jwt.signing=RS256\n"),
        "jars": ("/opt/ibank/lib", ["ibank-portal-5.3.0", "keycloak-core-24.0.5", "nimbus-jose-jwt-9.37.3",
                                   "spring-security-core-6.2.4", "bcprov-jdk18on-1.77", "tomcat-embed-core-10.1.24"]),
        "certs": [
            ("nginx", "/etc/nginx/tls/internet-banking.crt", "internet-banking.bank.sandbox", ("rsa", 2048), "issuing", 398),
            ("java", "/opt/ibank/conf/oidc-token-signing.crt", "Meridian OIDC token signing", ("rsa", 2048), "issuing", 730),
        ],
        "nginx": "internet-banking.conf",
        "processes": [
            ("nginx", "/usr/sbin/nginx", 100, ["ssl", "crypto"], [443], []),
            ("java", "/usr/lib/jvm/java-21-openjdk/bin/java", 1001, ["jvm", "crypto"], [8080], [(CORE_IP, 8443)]),
        ],
    },
    "mobile-api": {
        "ip": "10.210.0.3", "fqdn": "mobile-api.bank.sandbox", "os": "alpine-3.20", "cmdb": "mobile-api.json",
        "cpu": "icelake-6338", "cores": 4, "nic": ("0x15ad", "0x07b0", 10000), "tpm": False,
        "applications": [{"name": "Mobile API Gateway", "services": ["nginx"]},
                         {"name": "Device Binding Service", "services": ["mobile-gw"]}],
        "packages": [("nginx", "1.26.2-r0"), ("libsodium", "1.0.19-r0"), ("ca-certificates", "20240705-r0")],
        "extra_libs": [("libsodium", "libsodium.so.26", "1.0.19-r0")],
        "certs": [
            ("nginx", "/etc/nginx/tls/mobile-api.crt", "mobile-api.bank.sandbox", ("ec", 256), "issuing", 398),
            ("mobile-gw", "/opt/mobile-gw/conf/device-attestation-ca.crt", "Meridian Device Attestation CA",
             ("ec", 384), "issuing", 1095),
        ],
        "nginx": "mobile-api.conf",
        "processes": [
            ("nginx", "/usr/sbin/nginx", 100, ["ssl", "crypto"], [443], []),
            ("mobile-gw", "/opt/mobile-gw/bin/mobile-gw", 1001, ["ssl", "crypto", "sodium"], [9443], [(CORE_IP, 8443)]),
        ],
    },
    "core-db": {
        "ip": CORE_IP, "fqdn": "core-banking-db.bank.sandbox", "os": "alpine-3.20", "cmdb": "core-banking-db.json",
        "cpu": "icelake-6348", "cores": 16, "nic": ("0x8086", "0x1593", 25000), "tpm": True,
        "applications": [{"name": "Core Ledger", "services": ["java"]},
                         {"name": "Ledger Database", "services": ["postgres"]}],
        "packages": [("postgresql15", "15.8-r0"), ("openjdk11-jre-headless", "11.0.25_p9-r0"), ("ca-certificates", "20240705-r0")],
        "java": ("java-11-openjdk", "11", "/usr/lib/jvm/java-11-openjdk/conf/security/java.security",
                 "jdk.tls.disabledAlgorithms=SSLv3, RC4, DES, MD5withRSA, DH keySize < 1024, EC keySize < 224, anon, NULL\n"
                 "jdk.certpath.disabledAlgorithms=MD2, MD5, RSA keySize < 1024\n"),
        "jars": ("/opt/core-ledger/lib", ["core-ledger-4.12.0", "bcprov-jdk15on-1.70", "postgresql-42.7.3",
                                         "jjwt-impl-0.11.5", "payshield-client-2.3.1"]),
        "certs": [
            ("postgres", "/etc/postgresql/ssl/core-db.crt", "core-banking-db.bank.sandbox", ("rsa", 2048), "issuing", 398),
            ("java", "/opt/core-ledger/conf/tls/ledger-api.crt", "ledger-api.core-banking.bank.sandbox",
             ("rsa", 2048), "issuing", 398),
        ],
        "postgres": "ssl = on\nssl_cert_file = '/etc/postgresql/ssl/core-db.crt'\nssl_min_protocol_version = 'TLSv1.2'\n"
                    "ssl_ciphers = 'ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256:AES256-SHA'\n",
        "processes": [
            ("postgres", "/usr/bin/postgres", 70, ["ssl", "crypto"], [5432], []),
            ("java", "/usr/lib/jvm/java-11-openjdk/bin/java", 1001, ["jvm", "crypto"], [8443], [(HSM_IP, 1500)]),
        ],
        "hsm_client": "payshield-client-2.3.1",
    },
    "hsm-sim": {
        "ip": HSM_IP, "fqdn": "hsm-sim.bank.sandbox", "os": "alpine-3.20", "cmdb": "hsm-sim.json",
        "cpu": "icelake-6338", "cores": 2, "nic": ("0x15ad", "0x07b0", 10000), "tpm": False,
        "applications": [{"name": "payShield 10K (simulated)", "services": ["hsm-sim"]}],
        "packages": [("python3", "3.12.7-r0"), ("ca-certificates", "20240705-r0")],
        "certs": [("hsm-sim", "/etc/ssl/hsm/hsm-sim.crt", "hsm-sim.bank.sandbox", ("rsa", 2048), "self", 730)],
        "processes": [("hsm-sim", "/usr/bin/python3.12", 1001, ["ssl", "crypto"], [8443, 1500], [])],
        "hsm_inventory": "/var/lib/payshield-sim/inventory.json",
    },
    "legacy-branch": {
        "ip": "10.210.0.5", "fqdn": "legacy-branch.bank.sandbox", "os": "debian-10", "cmdb": "legacy-branch.json",
        "cpu": "broadwell-2620v4", "cores": 4, "nic": ("0x14e4", "0x1657", 1000), "tpm": True,
        "applications": [{"name": "Branch Web Portal", "services": ["nginx"]},
                         {"name": "Teller Client Gateway", "services": ["java"]},
                         {"name": "Branch Admin SSH", "services": ["sshd"]}],
        "packages": [("nginx", "1.14.2-2+deb10u5"), ("openssh-server", "1:7.9p1-10+deb10u4"),
                     ("openjdk-8-jre-headless", "8u412-ga-1~deb10u1"), ("libgcrypt20", "1.8.4-5+deb10u1")],
        "extra_libs": [("libgcrypt20", "libgcrypt.so.20", "1.8.4-5+deb10u1")],
        "java": ("java-8-openjdk-amd64", "8", "/usr/lib/jvm/java-8-openjdk-amd64/jre/lib/security/java.security",
                 "jdk.tls.disabledAlgorithms=SSLv3, RC4, DES, MD5withRSA, DH keySize < 1024\n"
                 "jdk.certpath.disabledAlgorithms=MD2, MD5, RSA keySize < 1024\n"),
        "jars": ("/opt/teller/lib", ["teller-gateway-2.4.1", "bcprov-jdk15on-1.60", "commons-codec-1.10", "log4j-1.2.17"]),
        "certs": [("nginx", "/etc/nginx/tls/legacy-branch.crt", "legacy-branch.bank.sandbox", ("rsa", 1024), "self", 31)],
        "nginx": "legacy-branch.conf",
        "sshd": {"keys": [("rsa", 2048), ("ed25519", None)],
                 "config": "Port 22\nHostKey /etc/ssh/ssh_host_rsa_key\nHostKey /etc/ssh/ssh_host_ed25519_key\n"
                           "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1\nHostKeyAlgorithms +ssh-rsa\n"
                           "Ciphers aes256-ctr,aes128-cbc,3des-cbc\nMACs hmac-sha2-256,hmac-sha1\n"},
        "processes": [
            ("nginx", "/usr/sbin/nginx", 33, ["ssl", "crypto"], [443], []),
            ("java", "/usr/lib/jvm/java-8-openjdk-amd64/jre/bin/java", 1001, ["jvm", "crypto"], [], [(CORE_IP, 8443)]),
            ("sshd", "/usr/sbin/sshd", 0, ["crypto", "gcrypt"], [22], []),
        ],
    },
}

#: the business system each server belongs to (the CMDB mapping the agents carry)
SYSTEMS: dict[str, dict[str, Any]] = {
    "swift-gateway": {"name": "SWIFT Gateway", "owner": "Payments Operations", "criticality": "tier-0",
                      "business_service": "Cross-border payments (SWIFT FIN / ISO 20022)",
                      "depends_on": [{"name": "Core Banking", "via": "ISO 20022 pacs messages over TLS"},
                                     {"name": "Payment HSM", "via": "message signing keys (payShield host commands)"}]},
    "internet-banking": {"name": "Internet Banking", "owner": "Digital Channels", "criticality": "tier-0",
                         "business_service": "Retail and corporate internet banking",
                         "depends_on": [{"name": "Core Banking", "via": "account and ledger API over TLS"}]},
    "mobile-api": {"name": "Mobile Banking API", "owner": "Digital Channels", "criticality": "tier-1",
                   "business_service": "Mobile banking app back end",
                   "depends_on": [{"name": "Core Banking", "via": "account and ledger API over TLS"}]},
    "core-db": {"name": "Core Banking", "owner": "Core Banking Platform", "criticality": "tier-0",
                "business_service": "Accounts, ledger and posting",
                "depends_on": [{"name": "Payment HSM", "via": "PIN and card keys"}]},
    "hsm-sim": {"name": "Payment HSM", "owner": "Payments Security", "criticality": "tier-0",
                "business_service": "PIN translation, card verification and message signing"},
    "legacy-branch": {"name": "Branch Banking", "owner": "Branch Technology", "criticality": "tier-2",
                      "business_service": "Branch teller and back office",
                      "depends_on": [{"name": "Core Banking", "via": "teller posting over TLS"}]},
}
SYSTEMS["payments-bastion"] = SYSTEMS["swift-gateway"]

AGENT_NAMES = {
    "swift-gateway": "mrdn-sbx-dc1-swiftgw01", "internet-banking": "mrdn-sbx-dc1-ibank01",
    "core-db": "mrdn-sbx-dc1-coredb01", "payments-bastion": "mrdn-sbx-dc1-paybastion01",
    "mobile-api": "mrdn-sbx-dc1-mobileapi01", "legacy-branch": "mrdn-sbx-br0142-legacy01",
    "hsm-sim": "mrdn-sbx-dc1-hsmsim01",
}


#: per application: install paths (what of the server belongs to it) and the bank's capacity
#: plan — declared figures the agents carry as an approved mapping, never measured by them.
#: clients: who connects (sets the round-trip time the simulation assumes);
#: peak_new_tls_sessions_per_second / daily_new_tls_sessions: full handshakes, not requests;
#: daily_requests: calls that carry a signed token; signatures_per_day: signatures the
#: application creates; verifications_per_day: signatures it checks;
#: signature_retention_years: how long signed records are archived;
#: hsm_operations_per_second_peak: host commands sent to the payment HSM at peak.
APPLICATION_PLAN: dict[str, dict[str, Any]] = {
    "SWIFT Alliance Access": {"paths": ["/opt/swift/alliance"], "workload": {
        "clients": "partner", "peak_new_tls_sessions_per_second": 6, "daily_new_tls_sessions": 52000,
        "signatures_per_day": 185000, "verifications_per_day": 210000, "signature_retention_years": 10,
        "hsm_operations_per_second_peak": 48, "signed_artifact": "ISO 20022 / FIN message (LAU + PKI signature)"}},
    "Alliance Web Platform": {"paths": ["/etc/nginx"], "workload": {
        "clients": "datacenter", "peak_new_tls_sessions_per_second": 3, "daily_new_tls_sessions": 9000}},
    "Payments Jump Host": {"paths": ["/etc/ssh"], "workload": {
        "clients": "datacenter", "peak_new_ssh_sessions_per_second": 1, "daily_new_ssh_sessions": 420}},
    "Internet Banking Web": {"paths": ["/etc/nginx"], "workload": {
        "clients": "internet", "peak_new_tls_sessions_per_second": 180, "daily_new_tls_sessions": 4200000}},
    "Customer Authentication (OIDC)": {"paths": ["/opt/ibank"], "workload": {
        "clients": "datacenter", "signatures_per_day": 1600000, "daily_requests": 38000000,
        "verifications_per_day": 38000000, "signature_retention_years": 0, "token_transport": "cookie",
        "signed_artifact": "OIDC ID / access token (JWT)"}},
    "Mobile API Gateway": {"paths": ["/etc/nginx"], "workload": {
        "clients": "mobile", "peak_new_tls_sessions_per_second": 260, "daily_new_tls_sessions": 6500000}},
    "Device Binding Service": {"paths": ["/opt/mobile-gw"], "workload": {
        "clients": "datacenter", "verifications_per_day": 900000, "signed_artifact": "device attestation"}},
    "Core Ledger": {"paths": ["/opt/core-ledger"], "workload": {
        "clients": "datacenter", "peak_new_tls_sessions_per_second": 40, "daily_new_tls_sessions": 1100000,
        "hsm_operations_per_second_peak": 140}},
    "Ledger Database": {"paths": ["/etc/postgresql"], "workload": {
        "clients": "datacenter", "peak_new_tls_sessions_per_second": 12, "daily_new_tls_sessions": 160000}},
    "payShield 10K (simulated)": {"paths": ["/var/lib/payshield-sim", "/etc/ssl/hsm"], "workload": {
        "clients": "datacenter", "peak_new_tls_sessions_per_second": 4, "daily_new_tls_sessions": 30000}},
    "Branch Web Portal": {"paths": ["/etc/nginx"], "workload": {
        "clients": "branch-wan", "peak_new_tls_sessions_per_second": 25, "daily_new_tls_sessions": 310000}},
    "Teller Client Gateway": {"paths": ["/opt/teller"], "workload": {
        "clients": "branch-wan", "peak_new_tls_sessions_per_second": 8, "daily_new_tls_sessions": 95000}},
    "Branch Admin SSH": {"paths": ["/etc/ssh"], "workload": {
        "clients": "branch-wan", "peak_new_ssh_sessions_per_second": 1, "daily_new_ssh_sessions": 60}},
}


def system_record(host: str) -> dict[str, Any]:
    """The agent's ``system`` config for one server: the CMDB mapping plus its applications."""
    apps = [{**app, **APPLICATION_PLAN.get(app["name"], {})} for app in PROFILES[host].get("applications") or []]
    return {**SYSTEMS[host], "applications": apps}


# --------------------------------------------------------------------------- #
# writing helpers
# --------------------------------------------------------------------------- #

def _w(path: Path, data: str | bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data)
    return path


def _hex_ip(ip: str) -> str:
    a, b, c, d = (int(x) for x in ip.split("."))
    return f"{d:02X}{c:02X}{b:02X}{a:02X}"


def _name(cn: str) -> x509.Name:
    if cn.startswith("o="):  # a SWIFTNet distinguished name, kept verbatim as the CN
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn),
                          x509.NameAttribute(NameOID.ORGANIZATION_NAME, "S.W.I.F.T. SCRL (sandbox)")])
    return x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "IN"),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Meridian Bank (Sandbox)"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _key(spec: tuple[str, int | None]):
    kind, size = spec
    if kind == "rsa":
        return rsa.generate_private_key(public_exponent=65537, key_size=int(size or 2048))
    if kind == "ec":
        return ec.generate_private_key(ec.SECP384R1() if size == 384 else ec.SECP256R1())
    if kind == "ed25519":
        return ed25519.Ed25519PrivateKey.generate()
    if kind == "dsa":
        return dsa.generate_private_key(key_size=1024)
    raise ValueError(kind)


class _Pki:
    """A Meridian root → issuing CA hierarchy and a SWIFTNet PKI CA, persisted under ``base/pki``."""

    def __init__(self, base: Path):
        self.dir = base / "pki"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.root = self._ca("root", "Meridian Root CA G2", ("rsa", 4096), None, 7300)
        self.issuing = self._ca("issuing", "Meridian Issuing CA 1", ("rsa", 3072), self.root, 3650)
        self.swift = self._ca("swift", "SWIFTNet PKI CA (sandbox)", ("rsa", 2048), None, 3650)

    def _ca(self, label: str, cn: str, spec, parent, days: int):
        cert_path, key_path = self.dir / f"{label}.crt", self.dir / f"{label}.key"
        if cert_path.exists() and key_path.exists():
            cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
            key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
            return cert, key
        key = _key(spec)
        subject = _name(cn)
        issuer_cert, issuer_key = parent if parent else (None, key)
        now = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=400)
        cert = (x509.CertificateBuilder().subject_name(subject)
                .issuer_name(issuer_cert.subject if issuer_cert else subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now).not_valid_after(now + dt.timedelta(days=days))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .sign(issuer_key, hashes.SHA256()))
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
        return cert, key

    def leaf(self, cache: Path, cn: str, spec, issuer: str, days: int, ip: str | None) -> bytes:
        if cache.exists():
            return cache.read_bytes()
        key = _key(spec)
        now = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)
        builder = (x509.CertificateBuilder().subject_name(_name(cn)).public_key(key.public_key())
                   .serial_number(x509.random_serial_number())
                   .not_valid_before(now).not_valid_after(now + dt.timedelta(days=days)))
        if "." in cn and " " not in cn and not cn.startswith("o="):
            sans: list[x509.GeneralName] = [x509.DNSName(cn)]
            if ip:
                import ipaddress
                sans.append(x509.IPAddress(ipaddress.ip_address(ip)))
            builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
        if issuer == "self":
            cert = builder.issuer_name(_name(cn)).sign(key, hashes.SHA256())
        else:
            ca_cert, ca_key = {"issuing": self.issuing, "swift": self.swift}[issuer]
            cert = builder.issuer_name(ca_cert.subject).sign(ca_key, hashes.SHA256())
        pem = cert.public_bytes(serialization.Encoding.PEM)
        _w(cache, pem)
        return pem


def _ssh_pub(cache: Path, kind: str, size: int | None, host: str) -> str:
    if cache.exists():
        return cache.read_text()
    key = _key(("ec", size) if kind == "ecdsa" else (kind, size))
    line = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    text = f"{line} root@{host}\n"
    _w(cache, text)
    return text


# --------------------------------------------------------------------------- #
# one server
# --------------------------------------------------------------------------- #

def build(base: Path, host: str, *, pki: _Pki | None = None) -> dict[str, Any]:
    """Build one server under ``base/<host>``; return the Cryptava config for it."""
    p = PROFILES[host]
    osd = OS[p["os"]]
    home = base / host
    root, proc, sys_ = home / "root", home / "proc", home / "sys"
    for tree in (root, proc, sys_):  # rebuilt every time; generated keys and certificates live in keep/
        shutil.rmtree(tree, ignore_errors=True)
    pki = pki or _Pki(base)
    keep = home / "keep"  # generated keys and certificates survive rebuilds

    libdir = osd["libdir"]
    ossl_ver, libssl, libcrypto, ssl_pkg, crypto_pkg = osd["openssl"]
    libs = {"ssl": f"{libdir}/{libssl}", "crypto": f"{libdir}/{libcrypto}"}
    owned: list[tuple[str, str, list[str]]] = [(ssl_pkg, ossl_ver, [libs["ssl"]]), (crypto_pkg, ossl_ver, [libs["crypto"]])]
    for pkg, soname, ver in p.get("extra_libs") or []:
        key = {"libsodium": "sodium", "libgcrypt20": "gcrypt"}.get(pkg, pkg)
        libs[key] = f"{libdir}/{soname}"
        owned.append((pkg, ver, [libs[key]]))
    if p.get("java"):
        jdk, _major, _sec, _text = p["java"]
        libs["jvm"] = (f"/usr/lib/jvm/{jdk}/jre/lib/amd64/server/libjvm.so" if jdk.startswith("java-8")
                       else f"/usr/lib/jvm/{jdk}/lib/server/libjvm.so")
    for path in libs.values():
        _w(root / path.lstrip("/"), b"\x7fELF sandbox")

    # -- identity, OS, packages --------------------------------------------- #
    _w(root / "etc/hostname", host + "\n")
    _w(root / "etc/machine-id", (host.encode().hex() * 4)[:32] + "\n")
    _w(root / "etc/os-release", osd["os_release"])
    _w(root / "etc/passwd", "root:x:0:0:root:/root:/bin/sh\nwww-data:x:33:33::/var/www:/sbin/nologin\n"
                            "nginx:x:100:101::/var/lib/nginx:/sbin/nologin\npostgres:x:70:70::/var/lib/postgresql:/bin/sh\n"
                            "app:x:1001:1001::/opt:/sbin/nologin\n")
    merged: dict[str, tuple[str, list[str]]] = {}
    for name, ver, files in list(owned) + [(name, ver, []) for name, ver in p.get("packages") or []]:
        have = merged.setdefault(name, (ver, []))
        have[1].extend(f for f in files if f not in have[1])
    packages = [(name, ver, files) for name, (ver, files) in merged.items()]
    if osd["pkgdb"] == "apk":
        records = []
        for name, ver, files in packages:
            lines = [f"P:{name}", f"V:{ver}", "A:x86_64", "m:Alpine Linux maintainers"]
            for f in files:
                folder, base_name = f.lstrip("/").rsplit("/", 1)
                lines += [f"F:{folder}", f"R:{base_name}"]
            records.append("\n".join(lines))
        _w(root / "lib/apk/db/installed", "\n\n".join(records) + "\n\n")
    else:
        stanzas = []
        for name, ver, files in packages:
            stanzas.append(f"Package: {name}\nStatus: install ok installed\nArchitecture: amd64\n"
                           f"Maintainer: Debian maintainers\nVersion: {ver}\n")
            if files:
                _w(root / f"var/lib/dpkg/info/{name}:amd64.list", "/.\n" + "\n".join(files) + "\n")
        _w(root / "var/lib/dpkg/status", "\n".join(stanzas))

    # -- trust store and certificates --------------------------------------- #
    trust = b"".join(c.public_bytes(serialization.Encoding.PEM) for c, _ in (pki.root, pki.issuing, pki.swift))
    _w(root / "etc/ssl/certs/ca-certificates.crt", trust)
    for _svc, path, cn, spec, issuer, days in p.get("certs") or []:
        pem = pki.leaf(keep / "certs" / Path(path).name, cn, spec, issuer, days, p["ip"] if "." in cn else None)
        chain = pem + (pki.issuing[0].public_bytes(serialization.Encoding.PEM) if issuer == "issuing" else b"")
        _w(root / path.lstrip("/"), chain)

    if p.get("nginx"):
        conf = (NGINX_CONF / p["nginx"]).read_text().replace("/certs/", "/etc/nginx/tls/")
        _w(root / "etc/nginx/conf.d" / p["nginx"], conf)
        _w(root / "etc/nginx/tls" / p["nginx"].replace(".conf", ".key"),
           "-----BEGIN PRIVATE KEY-----\nnot-a-real-key\n-----END PRIVATE KEY-----\n")
    if p.get("postgres"):
        _w(root / "etc/postgresql/postgresql.conf", p["postgres"])
    if p.get("java"):
        jdk, _major, sec_path, text = p["java"]
        _w(root / sec_path.lstrip("/"), text)
    if p.get("jars"):
        jar_dir, names = p["jars"]
        for name in names:
            _w(root / jar_dir.lstrip("/") / f"{name}.jar", b"PK\x03\x04")
    _w(root / "etc/ssl/openssl.cnf", "[system_default_sect]\nMinProtocol = TLSv1.2\nCipherString = DEFAULT@SECLEVEL=2\n"
       if p["os"] != "debian-10" else "[system_default_sect]\nMinProtocol = TLSv1\nCipherString = DEFAULT@SECLEVEL=1\n")

    sshd = p.get("sshd")
    if sshd:
        config = sshd["config_file"].read_text() if sshd.get("config_file") else sshd["config"]
        _w(root / "etc/ssh/sshd_config", config)
        for kind, size in sshd["keys"]:
            name = {"rsa": "rsa", "ecdsa": "ecdsa", "ed25519": "ed25519", "dsa": "dsa"}[kind]
            _w(root / f"etc/ssh/ssh_host_{name}_key.pub", _ssh_pub(keep / f"ssh_{name}.pub", kind, size, host))

    # -- /proc ---------------------------------------------------------------- #
    model, flags = CPU[p["cpu"]]
    _w(proc / "cpuinfo", "".join(f"processor\t: {i}\nvendor_id\t: GenuineIntel\nmodel name\t: {model}\n"
                                 f"flags\t\t: {flags}\n\n" for i in range(p["cores"])))
    _w(proc / "meminfo", "MemTotal:       65843204 kB\nMemAvailable:   30000000 kB\n")
    _w(proc / "stat", "cpu  100 0 0 900 0 0 0 0 0 0\n")
    _w(proc / "loadavg", "0.40 0.35 0.30 2/180 4242\n")
    _w(proc / "sys/crypto/fips_enabled", "0\n")
    _w(proc / "sys/kernel/osrelease", osd["kernel"] + "\n")
    _w(proc / "sys/kernel/hostname", host + "\n")
    _w(proc / "1/cgroup", "0::/init.scope\n")
    header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    rows: list[str] = []
    inode = 20000
    proc_inodes: dict[int, list[str]] = {}
    me = _hex_ip(p["ip"])
    for idx, (comm, _exe, uid, _maps, listens, peers) in enumerate(p["processes"]):
        pid = 300 + idx * 111
        proc_inodes[pid] = []
        for port in listens:
            inode += 1
            local = "0100007F" if port in (8080, 9443) else "00000000"  # app ports behind nginx stay on loopback
            rows.append(f"{len(rows):4d}: {local}:{port:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000 "
                        f"{uid:5d}        0 {inode} 1\n")
            proc_inodes[pid].append(str(inode))
        for n, (peer, port) in enumerate(peers):
            inode += 1
            rows.append(f"{len(rows):4d}: {me}:{51000 + idx * 10 + n:04X} {_hex_ip(peer)}:{port:04X} 01 00000000:00000000 "
                        f"00:00000000 00000000 {uid:5d}        0 {inode} 1\n")
            proc_inodes[pid].append(str(inode))
    _w(proc / "net/tcp", header + "".join(rows))
    for name in ("tcp6", "udp", "udp6"):
        _w(proc / "net" / name, header)
    for idx, (comm, exe, uid, maps, _l, _p) in enumerate(p["processes"]):
        pid = 300 + idx * 111
        d = proc / str(pid)
        _w(d / "comm", comm + "\n")
        _w(d / "status", f"Name:\t{comm}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
        mapped = [libs[m] for m in maps if m in libs]
        _w(d / "maps", "".join(f"7f00{i:08x}-7f00{i + 1:08x} r-xp 00000000 08:01 {i} {path}\n"
                               for i, path in enumerate(mapped, start=1))
           + "7f0100000000-7f0100100000 r-xp 00000000 08:01 99 /lib/ld-musl-x86_64.so.1\n")
        (d / "fd").mkdir(parents=True, exist_ok=True)
        for n, ino in enumerate(proc_inodes[pid], start=3):
            os.symlink(f"socket:[{ino}]", d / "fd" / str(n))
        os.symlink(exe, d / "exe")
        os.symlink(str(root), d / "root")

    # -- HSM: the device's key table, and the client configuration that points at it #
    hsm = _hsm_inventory()
    extra: dict[str, Any] = {}
    if p.get("hsm_inventory"):
        _w(root / p["hsm_inventory"].lstrip("/"), json.dumps(hsm, indent=2) + "\n")
        extra["hsm_inventory"] = p["hsm_inventory"]
    if p.get("hsm_client"):
        _w(root / "etc/payshield/client.conf",
           f"# payShield host-command client ({p['hsm_client']})\nhost = {HSM_IP}\nport = 1500\n"
           f"vendor = {hsm['vendor']}\nmodel = {hsm['model']}\nserial = {hsm['serial_number']}\n"
           f"partition = {hsm['partition']}\nclient = {p['hsm_client']}\n")

    # -- /sys (hardware identity from the CMDB record) ---------------------- #
    record = json.loads((CMDB / p["cmdb"]).read_text())
    hw = record.get("hardware") or {}
    dmi = sys_ / "class/dmi/id"
    virtual = "virtual" in str(hw.get("platform") or "")
    for name, value in {"sys_vendor": hw.get("manufacturer") or "unknown", "product_name": hw.get("model") or "unknown",
                        "product_serial": hw.get("serial_number") or "", "chassis_asset_tag": hw.get("asset_tag") or "",
                        "bios_vendor": "VMware, Inc." if virtual else (hw.get("manufacturer") or ""),
                        "bios_version": "VMW71.00V.21100432.B64.2301110304" if virtual else
                        {"debian-10": "P89 v2.80"}.get(p["os"], "U46 v1.62"),
                        "bios_date": "01/11/2023" if virtual else "06/18/2024"}.items():
        _w(dmi / name, f"{value}\n")
    vendor, device, speed = p["nic"]
    _w(sys_ / "class/net/eth0/address", "02:42:0a:d2:00:%02x\n" % int(p["ip"].rsplit(".", 1)[1]))
    _w(sys_ / "class/net/eth0/device/vendor", vendor + "\n")
    _w(sys_ / "class/net/eth0/device/device", device + "\n")
    _w(sys_ / "class/net/eth0/speed", f"{speed}\n")
    if p.get("tpm"):
        _w(sys_ / "class/tpm/tpm0/tpm_version_major", "2\n")
        _w(sys_ / "class/tpm/tpm0/device/caps", "Manufacturer: 0x49465800\nTCG version: 2.0\n")

    return {"root": str(root), "proc": str(proc), "sys": str(sys_), "primary_ip": p["ip"], "fqdn": p["fqdn"],
            "hostname": host, "domain": "bank.sandbox", "probe_listeners": False, "dmidecode": False,
            "jar_dirs": ["/opt"], "cert_dirs": ["/opt"], "asset_record": str(CMDB / p["cmdb"]),
            "system": system_record(host), **extra}


def _hsm_inventory() -> dict[str, Any]:
    """The sandbox HSM's key table — one definition, shared with ``sandbox/estate/hsm_sim.py``."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("hsm_sim", ESTATE / "hsm_sim.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return dict(module.INVENTORY)


def build_all(base: Path) -> dict[str, dict[str, Any]]:
    """Build all seven servers; return ``{host: cryptava config}``."""
    base.mkdir(parents=True, exist_ok=True)
    pki = _Pki(base)
    return {host: build(base, host, pki=pki) for host in PROFILES}


if __name__ == "__main__":  # pragma: no cover - manual use
    import sys

    target = Path(sys.argv[1] if len(sys.argv) > 1 else "/tmp/meridian-hosts")
    for name, cfg in build_all(target).items():
        print(f"{name:18s} {cfg['primary_ip']:12s} {cfg['system']['name']}")
