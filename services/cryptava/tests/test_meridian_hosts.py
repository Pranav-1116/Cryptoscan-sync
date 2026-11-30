"""The Meridian sandbox servers through the real agent: HSM key table and client configuration,
and the applications with their file paths and declared capacity plan.

``sandbox/hosts/meridian_hosts.py`` builds the seven bank servers as directory trees; the
agent collects each exactly as it does on a real host. What must hold:

* the payment HSM's key-table export becomes an HSM asset with its firmware, licensed
  throughput, vendor mechanism list and every key slot *with its owning application*
  (the key-custodian register), hosted on the HSM server and used by its own service;
* an application host's payShield client configuration links the service that connects to
  the HSM's address to the same HSM (``uses_hsm``), from runtime evidence;
* each declared application is an APPLICATION asset that its services, packages,
  certificates and keys are ``part_of`` — packages and files by their path — and it carries
  its capacity plan (``workload``) as a fact, which the system simulation reads.
"""

from __future__ import annotations

import sys
from functools import lru_cache
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "sandbox" / "hosts"))

import meridian_hosts as mh  # noqa: E402
from cryptava.agent import build_payload, collect  # noqa: E402
from cryptava.config import load_config  # noqa: E402


@lru_cache(maxsize=1)
def _built(base: str):
    return mh.build_all(Path(base))


@pytest.fixture(scope="module")
def estate(tmp_path_factory):
    base = tmp_path_factory.mktemp("meridian")
    configs = _built(str(base))
    payloads = {}

    def payload(host):
        if host not in payloads:
            cfg = load_config(env={})
            cfg.update(configs[host])
            cfg["estate"] = "meridian-test"
            payloads[host] = build_payload(collect(cfg), cfg, contributor="t", key=None)
        return payloads[host]

    return payload


def _assets(p, kind):
    return [a for a in p["assets"] if a["type"] == kind]


def _facts(p, target):
    out = {}
    for e in p["evidence"]:
        if e["target"] == target:
            out.update(e.get("facts") or {})
    return out


def _rels(p, predicate):
    return [(r["subject"], r["object"]) for r in p["relationships"] if r["predicate"] == predicate]


def _name(p, ref):
    return next(a["name"] for a in p["assets"] if a["ref"] == ref)


def test_hsm_key_table_becomes_an_hsm_with_owned_slots(estate):
    p = estate("hsm-sim")
    hsms = _assets(p, "HSM")
    assert len(hsms) == 1
    hsm = hsms[0]["ref"]
    facts = _facts(p, hsm)
    assert facts["licensed_operations_per_second"] == 250
    assert facts["firmware"] == "v3.4.1-sandbox"
    slots = {s["label"]: s for s in facts["key_slots"]}
    assert slots["SWIFT-LAU-SIGN"]["algorithm"] == "RSA-2048"
    assert slots["SWIFT-LAU-SIGN"]["application"] == "SWIFT Alliance Access"
    assert slots["TPK-TERM-42"]["application"] == "Core Ledger"
    caps = [e["facts"] for e in p["evidence"] if e["target"] == hsm and e["facts"].get("role") == "capability"]
    assert caps and "RSA-2048" in caps[0]["supported_algorithms"]
    assert not any(a.startswith("ML-") for a in caps[0]["supported_algorithms"])   # no PQC mechanism
    # on its own server, used by the process that answers host commands
    assert any(s == hsm for s, _ in _rels(p, "hosted_on"))
    assert any(o == hsm and _name(p, s) == "hsm-sim" for s, o in _rels(p, "uses_hsm"))


def test_application_host_links_its_service_to_the_hsm(estate):
    p = estate("swift-gateway")
    hsms = _assets(p, "HSM")
    assert hsms, "the payShield client configuration names the HSM"
    hsm = hsms[0]["ref"]
    users = [_name(p, s) for s, o in _rels(p, "uses_hsm") if o == hsm]
    assert "java" in users   # SWIFT Alliance Access's JVM connects to the HSM's address


def test_applications_carry_their_members_and_capacity_plan(estate):
    p = estate("swift-gateway")
    apps = {a["name"]: a["ref"] for a in _assets(p, "APPLICATION")}
    assert {"SWIFT Alliance Access", "Alliance Web Platform"} <= set(apps)
    saa = apps["SWIFT Alliance Access"]
    members = {(next(a["type"] for a in p["assets"] if a["ref"] == s), _name(p, s))
               for s, o in _rels(p, "part_of") if o == saa}
    kinds = {k for k, _ in members}
    assert "SERVICE" in kinds and "PACKAGE" in kinds and "CERTIFICATE" in kinds
    assert any(n.startswith("bcprov-jdk18on") for k, n in members if k == "PACKAGE")   # by its path
    workload = _facts(p, saa)["workload"]
    assert workload["signature_retention_years"] == 10
    assert workload["hsm_operations_per_second_peak"] == 48
    assert workload["clients"] == "partner"
    # the web platform is a different application on the same host: its nginx is not SAA's
    web = apps["Alliance Web Platform"]
    assert not any(o == saa and _name(p, s) == "nginx" for s, o in _rels(p, "part_of"))
    assert any(o == web and _name(p, s) == "nginx" for s, o in _rels(p, "part_of"))


def test_every_application_in_the_plan_is_reported_with_a_workload(estate):
    seen = {}
    for host in mh.PROFILES:
        p = estate(host)
        for a in _assets(p, "APPLICATION"):
            seen[a["name"]] = _facts(p, a["ref"]).get("workload")
    planned = set(mh.APPLICATION_PLAN)
    assert planned <= set(seen), planned - set(seen)
    assert all(seen[name] for name in planned)
