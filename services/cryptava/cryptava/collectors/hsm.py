"""HSMs: the devices that hold a host's keys, and which services use them.

Two sides, both read from what is actually on the host or the device:

* **The HSM itself** — on the host that administers it, the agent reads the device's key
  table: either an inventory export left by the HSM's management console
  (``hsm_inventory``: a JSON file — device, vendor, serial, firmware, partition, key slots,
  supported mechanisms, licensed throughput) or the management endpoint itself
  (``hsm_admin``: ``host:port``; the endpoint answers a TLS connection with the same JSON
  document, as the sandbox stand-in does). Each key slot is reported with its algorithm —
  an AES-256 zone PIN key, a 3DES card-verification key — because those are the keys an
  algorithm change has to re-wrap, re-issue or retire.
* **The services that use it** — HSM client configuration files on an application host
  (``hsm_client_configs``, default ``/etc/payshield/*.conf`` and ``/etc/hsm/*.conf``; plain
  ``key = value``: ``host``, ``port``, ``vendor``, ``model``, ``serial``, ``partition``). A service
  that holds an established connection to the configured address gets a ``uses_hsm`` edge
  (RUNTIME_OBSERVATION: the agent saw the socket); a configured HSM nothing is connected
  to right now is still reported, linked to the host (CONFIGURATION).

The device's supported mechanisms are kept as a ``VENDOR_DECLARED`` capability, never as
a key in use. A host with no HSM configuration reports no HSM plane at all — no claim is
made either way.
"""

from __future__ import annotations

import json
import socket
import ssl
from typing import Any

from cryptava.collectors import Context
from cryptava.observation import source
from cryptava.util import slug

PLANE = "HBOM · HSM"
DEFAULT_CLIENT_DIRS = ("/etc/payshield", "/etc/hsm")


def _read_admin(address: str, timeout: float) -> dict[str, Any]:
    host, _, port = address.rpartition(":")
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # the inventory is read, not trusted for identity
    with socket.create_connection((host or "127.0.0.1", int(port)), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=host or None) as tls:
            data = b""
            while not data.endswith(b"\n") and len(data) < 1_000_000:
                chunk = tls.recv(65536)
                if not chunk:
                    break
                data += chunk
    document = json.loads(data.decode("utf-8", "replace") or "{}")
    return document.get("inventory") if isinstance(document.get("inventory"), dict) else document


def _parse_conf(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if "=" in line:
            key, _, value = line.partition("=")
            out[key.strip().lower().replace("hsm.", "")] = value.strip()
    return out


def _hsm_ref(ctx: Context, vendor: str, model: str, serial: str, partition: str | None, *,
             firmware: str | None = None, address: str | None = None) -> str:
    return ctx.obs.asset(
        f"hsm:{slug(vendor, limit=30)}:{slug(serial, limit=40)}:{slug(partition or 'default', limit=30)}", "HSM",
        f"{model} ({serial})",
        identity={"vendor": vendor, "serial_number": serial, "partition": partition},
        attributes={"model": model, "firmware": firmware, "address": address}, source="cryptava-hsm")


def collect(ctx: Context) -> None:
    obs, view, config = ctx.obs, ctx.view, ctx.config
    sources: list[dict[str, Any]] = []
    found = 0

    # -- the device's own key table ---------------------------------------- #
    inventory: dict[str, Any] | None = None
    where = None
    if config.get("hsm_inventory"):
        where = str(config["hsm_inventory"])
        text = view.read_text(where)
        if text is None:
            sources.append(source(where, "HSM key-table export", "ABSENT"))
        else:
            inventory = json.loads(text)
    elif config.get("hsm_admin"):
        where = f"tls://{config['hsm_admin']}"
        try:
            inventory = _read_admin(str(config["hsm_admin"]), float(config.get("probe_timeout") or 2.5))
        except (OSError, ValueError, ssl.SSLError) as exc:
            sources.append(source(where, "HSM management endpoint", "UNAVAILABLE", note=str(exc)[:160]))
    if inventory:
        slots = [s for s in inventory.get("slots") or [] if isinstance(s, dict)]
        vendor = str(inventory.get("vendor") or "unknown vendor")
        model = str(inventory.get("model") or inventory.get("device") or "HSM")
        serial = str(inventory.get("serial_number") or inventory.get("device") or ctx.fqdn)
        ref = _hsm_ref(ctx, vendor, model, serial, inventory.get("partition"),
                       firmware=inventory.get("firmware"), address=inventory.get("address"))
        ev = obs.observe(ref, "STATIC_OBSERVED", {
            "device": inventory.get("device"), "model": model, "firmware": inventory.get("firmware"),
            "partition": inventory.get("partition"), "host": ctx.fqdn, "source": where,
            "key_slots": [{"slot": s.get("slot"), "label": s.get("label"), "algorithm": s.get("algorithm"),
                           "usage": s.get("usage"), "application": s.get("application")} for s in slots],
            "fips_mode": (inventory.get("compliance") or {}).get("fips_mode"),
            "pci_pts": (inventory.get("compliance") or {}).get("pci_pts"),
            "licensed_operations_per_second": inventory.get("licensed_operations_per_second"),
        }, layer="HSM", source="cryptava-hsm")
        if inventory.get("supported_algorithms"):
            obs.observe(ref, "VENDOR_DECLARED", {
                "role": "capability", "supported_algorithms": list(inventory["supported_algorithms"]),
                "basis": f"{model} firmware {inventory.get('firmware')} mechanism list", "host": ctx.fqdn,
            }, layer="HSM", source="cryptava-hsm")
        obs.relate(ref, "hosted_on", ctx.host_ref, basis="CONFIGURATION", evidence=[ev])
        for comm, svc in ctx.services.items():
            if comm in (inventory.get("served_by") or []):
                obs.relate(svc, "uses_hsm", ref, basis="RUNTIME_OBSERVATION", evidence=[ev])
        ctx.vendor_links.append((ref, vendor, model, inventory.get("firmware"), "HSM key-table export"))
        sources.append(source(where, "HSM key table: slots, algorithms, firmware", "READ", len(slots)))
        found += 1

    # -- services on this host that use an HSM ----------------------------- #
    paths = list(config.get("hsm_client_configs") or [])
    if not paths:
        for directory in DEFAULT_CLIENT_DIRS:
            paths += view.glob(directory, "*.conf")
    peers = {}
    for rel in obs.relationships.values():
        if rel["predicate"] == "connects_to" and rel["object"].startswith("remote:"):
            ident = obs.assets[rel["object"]]["identity"]
            peers.setdefault((ident.get("host"), ident.get("port")), []).append(rel["subject"])
    for path in paths:
        text = view.read_text(path)
        if text is None:
            continue
        conf = _parse_conf(text)
        if not conf.get("serial") or not conf.get("host"):
            sources.append(source(path, "HSM client configuration", "EMPTY", note="no host/serial configured"))
            continue
        address = f"{conf['host']}:{conf.get('port', '1500')}"
        ref = _hsm_ref(ctx, conf.get("vendor") or "unknown vendor", conf.get("model") or "HSM", conf["serial"],
                       conf.get("partition"), address=address)
        ev = obs.observe(ref, "CONFIGURED", {"configured_in": path, "address": address, "host": ctx.fqdn,
                                             "client_library": conf.get("client")}, layer="HSM", source="cryptava-hsm")
        users = [s for s in peers.get((conf["host"], conf.get("port", "1500")), []) if obs.assets[s]["type"] == "SERVICE"]
        for svc in users:
            obs.relate(svc, "uses_hsm", ref, basis="RUNTIME_OBSERVATION", evidence=[ev])
        if not users:
            obs.relate(ctx.host_ref, "uses_hsm", ref, basis="CONFIGURATION", evidence=[ev])
        sources.append(source(path, "HSM client configuration", "READ", 1,
                              note=f"{len(users)} service(s) connected to {address}"))
        found += 1

    if not sources:
        return  # no HSM configured or exported on this host: nothing is claimed either way
    status = "COMPLETE" if all(s["state"] == "READ" for s in sources) else "PARTIAL"
    obs.plane(PLANE, status, f"{found} HSM record(s) read", expected=len(sources), collected=found,
              sources=sources)
