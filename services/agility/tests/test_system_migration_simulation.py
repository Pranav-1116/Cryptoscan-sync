"""System-wise migration simulation on the TechBOM and the Digital Twin.

Runs on a captured Meridian Bank estate: the seven sandbox servers' agent reports exactly as
the server stored them (``fixtures/meridian_estate.json.gz``), rebuilt here through the real
``build_graph`` → ``project_all`` → ``twin_from_estate`` pipeline. Six systems, thirteen
applications with declared workloads, a payShield HSM whose key register names each key's
owning application, OpenSSL 1.1.1 to 3.3, Java 8 to 21, an end-of-life DL360 Gen9.
"""

from __future__ import annotations

import gzip
import json
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

import pytest

from agility import crypto_reference as ref
from agility.estate_migration_twin import twin_from_estate
from agility.system_migration_simulation import SCHEMA, simulate_system_change
from shared_models.estate_graph import build_graph

NOW = datetime(2026, 11, 16, tzinfo=timezone.utc)
FIXTURE = Path(__file__).with_name("fixtures") / "meridian_estate.json.gz"


@lru_cache(maxsize=1)
def _estate():
    payload = json.loads(gzip.decompress(FIXTURE.read_bytes()))
    g = build_graph(payload)
    twin = twin_from_estate(g.assets(), g.relationships(), g.evidence(), estate="meridian",
                            projection_id=g.fingerprint(), now=NOW)
    return {"assets": list(g.assets()), "relationships": list(g.relationships()), "evidence": list(g.evidence()),
            "twin": twin, "bom_set": g.project_all()}


def run(system, from_algo=None, to_algo=None, **kw):
    e = _estate()
    return simulate_system_change(assets=e["assets"], relationships=e["relationships"], evidence=e["evidence"],
                                  twin=e["twin"], bom_set=e["bom_set"], system=system, from_algo=from_algo,
                                  to_algo=to_algo, now=NOW, **kw)


def updates(result, category=None):
    rows = result["required_updates"]
    return [u for c in rows for u in rows[c] if category in (None, c)]


def app(result, name):
    return next(a for a in result["applications"] if a["name"] == name)


def uses(result, application=None):
    return [u for u in result["uses"] if application in (None, u["application"])]


# --------------------------------------------------------------------------- #
# reference table
# --------------------------------------------------------------------------- #

def test_reference_roles_and_companions():
    assert ref.roles_of("ML-KEM-768") == ("key_establishment",)
    assert ref.roles_of("ML-DSA-65") == ("signature",)
    assert set(ref.roles_of("RSA-2048")) >= {"signature", "key_establishment"}
    assert ref.COMPANION["signature"] == "ML-DSA-65"
    assert ref.canonical("RSA", 3072) == "RSA-3072"
    assert ref.family("sha256WithRSAEncryption") == "RSA"
    # sizes the impact figures rest on (FIPS 203/204)
    assert ref.spec("ML-DSA-65")["signature"] == 3309
    assert ref.spec("ML-KEM-768")["client_share"] == 1184


# --------------------------------------------------------------------------- #
# the stack: each system, its applications and everything under them
# --------------------------------------------------------------------------- #

def test_stack_without_a_change_lists_every_application_and_its_crypto():
    r = run("SWIFT Gateway")
    assert r["schema"] == SCHEMA and r["change"] is None and r["mutates_nothing"]
    names = {a["name"] for a in r["applications"]}
    assert {"SWIFT Alliance Access", "Alliance Web Platform", "Payments Jump Host"} <= names
    saa = app(r, "SWIFT Alliance Access")
    assert {lib["family"] for lib in saa["libraries"]} >= {"OpenSSL", "Java runtime (JCA/JCE)"}
    assert any(p["name"].startswith("bcprov-jdk18on") for p in saa["packages"])
    assert saa["hsms"] and saa["hsms"][0]["licensed_ops"] == 250
    assert saa["workload"]["signature_retention_years"] == 10
    # several algorithms across the system's applications, each with its role and purpose
    families = {a["family"] for a in r["algorithms"]}
    assert {"RSA", "ECDH", "EdDSA"} <= families   # the AES/3DES HSM keys belong to Core Ledger, not SWIFT
    hosts = {h["name"]: h for h in r["system"]["hosts"]}
    assert hosts["swift-gateway"]["logical_cpus"] and hosts["swift-gateway"]["platform"]
    assert r["system"]["calls"]  # SWIFT calls Core Banking / the HSM
    assert any(s["from_algo"] == "RSA" for s in r["suggested_changes"])


def test_hsm_slots_follow_the_key_register():
    """Core Ledger holds the PIN keys, SWIFT the signing keys — on the same shared HSM."""
    swift = run("SWIFT Gateway")
    core = run("Core Banking")
    swift_slots = {u["component"] for u in app(swift, "SWIFT Alliance Access")["uses"] if u["component_type"] == "HSM"}
    core_slots = {u["component"] for u in app(core, "Core Ledger")["uses"] if u["component_type"] == "HSM"}
    assert any("SWIFT-LAU-SIGN" in s for s in swift_slots) and not any("ZPK" in s for s in swift_slots)
    assert any("TPK-TERM-42" in s for s in core_slots) and not any("SWIFT-LAU" in s for s in core_slots)


def test_unknown_system_and_half_a_change_are_rejected():
    with pytest.raises(LookupError):
        run("Treasury")
    with pytest.raises(ValueError):
        run("SWIFT Gateway", "RSA", None)
    with pytest.raises(ValueError):
        run("SWIFT Gateway", "RSA", "NOT-AN-ALGORITHM")


# --------------------------------------------------------------------------- #
# RSA → ML-KEM: role split, every required update
# --------------------------------------------------------------------------- #

def test_rsa_to_mlkem_moves_key_transport_and_hands_signatures_to_the_companion():
    r = run("Core Banking", "RSA", "ML-KEM-768")
    moved = [u for u in uses(r) if u["change"] == "MOVES"]
    companion = [u for u in uses(r) if u["change"] == "COMPANION"]
    # Postgres offers AES256-SHA — RSA key transport — which ML-KEM replaces
    assert any(u["role"] == "key_establishment" and u["new_algorithm"] == "ML-KEM-768" for u in moved)
    # ML-KEM cannot sign: certificates go to ML-DSA-65
    assert companion and all(u["role"] == "signature" and u["new_algorithm"] == "ML-DSA-65" for u in companion)
    assert r["change"]["companion_for"]["signature"] == "ML-DSA-65"


def test_without_companions_signatures_are_not_covered():
    r = run("Core Banking", "RSA", "ML-KEM-768", companions=False)
    assert r["use_counts"]["COMPANION"] == 0
    assert r["use_counts"]["NOT_COVERED"] > 0
    assert any("quantum-vulnerable" in u["change_reason"] for u in uses(r) if u["change"] == "NOT_COVERED")


def test_required_updates_cover_every_category():
    r = run("Core Banking", "RSA", "ML-KEM-768")
    for category in ("dependencies", "software", "network", "vendors"):
        assert r["required_updates"][category], category
    assert not r["required_updates"]["hardware"]   # its HSM keys are AES/3DES and its servers are in support
    software = {u["subject"]: u for u in updates(r, "software")}
    assert software["OpenSSL 3.3.2"]["required"].startswith("OpenSSL 3.5")
    assert "Java runtime (JCA/JCE) 24" in software["Java runtime (JCA/JCE) 11"]["required"]
    assert any(s.startswith("bcprov-jdk15on") for s in software)   # the jdk15on line ended without ML-KEM
    assert any(s.startswith("postgres configuration") for s in software)
    network = updates(r, "network")
    assert any("TLS 1.3" in u["required"] and u["severity"] == "BLOCKER" for u in network)  # Postgres is TLS 1.2 only
    deps = updates(r, "dependencies")
    assert any("is called by" in u["subject"] for u in deps)            # its callers must follow
    assert any(u["subject"].startswith("certificate authority") for u in deps)
    assert any(u["subject"] == "OpenSSL Software Foundation" for u in updates(r, "vendors"))


def test_hsm_firmware_blocks_only_when_hsm_keys_move():
    # Core Banking's HSM keys are AES/3DES: an RSA change does not need new HSM firmware for them
    core = run("Core Banking", "RSA", "ML-KEM-768")
    assert not any("firmware or device" in u["required"] for u in updates(core, "hardware"))
    # SWIFT signs with RSA keys inside the payShield, which has no post-quantum mechanism
    swift = run("SWIFT Gateway", "RSA", "ML-DSA-65")
    hsm = [u for u in updates(swift, "hardware") if "firmware or device" in u["required"]]
    assert hsm and hsm[0]["severity"] == "BLOCKER" and "ML-DSA-65" in hsm[0]["required"]
    thales = next(u for u in updates(swift, "vendors") if u["subject"] == "Thales")
    assert thales["severity"] == "BLOCKER"


def test_legacy_branch_needs_os_server_and_tls_before_anything():
    r = run("Branch Banking", "RSA", "ML-KEM-768")
    software = {u["subject"]: u for u in updates(r, "software")}
    assert software["OpenSSL 1.1.1n"]["severity"] == "BLOCKER"
    assert software["operating system on legacy-branch"]["severity"] == "BLOCKER"
    assert any("end of life" in (u["current"] or "") for u in updates(r, "hardware"))
    assert any(p["title"] == "TLS 1.3 is not enabled" for p in r["problems"])
    assert r["verdict"] == "BLOCKED"


def test_3des_to_aes_is_an_hsm_change_with_new_slots():
    r = run("Core Banking", "3DES", "AES-256")
    moved = [u for u in uses(r) if u["change"] == "MOVES"]
    assert {u["component_type"] for u in moved} == {"HSM"}
    assert any("new slot" in u["required"] for u in updates(r, "hardware"))
    assert not any(u["severity"] == "BLOCKER" for u in updates(r))


# --------------------------------------------------------------------------- #
# migration-time and 24/7 impacts
# --------------------------------------------------------------------------- #

def _metric(result, application, label):
    impact = next(a for a in result["impact"]["applications"] if a["application"] == application)
    return next(m for m in impact["metrics"] if m["metric"].startswith(label))


def test_handshake_traffic_latency_and_middleboxes():
    r = run("Branch Banking", "RSA", "ML-KEM-768")
    hello = _metric(r, "Branch Web Portal", "ClientHello size")
    assert hello["today"] < 1460 < hello["during"]          # hybrid share → two packets
    hs = _metric(r, "Branch Web Portal", "bytes per full TLS handshake")
    assert hs["after"] > hs["today"] * 3 and hs["basis"] == "REFERENCE"
    daily = _metric(r, "Branch Web Portal", "handshake traffic per day")
    assert daily["basis"] == "MODELLED" and daily["after"] > daily["today"]
    titles = [p["title"] for p in r["problems"]]
    assert any("two packets" in t for t in titles)
    assert any("TCP initial window" in t for t in titles)


def test_internet_banking_signatures_break_cookies_and_browsers():
    r = run("Internet Banking", "RSA", "ML-DSA-65")
    token = _metric(r, "Customer Authentication (OIDC)", "token size")
    assert token["today"] < 4096 < token["after"]
    titles = [p["title"] for p in r["problems"] if p["severity"] == "BLOCKER"]
    assert any("cookie" in t for t in titles)
    assert any("browsers" in t for t in titles)
    latency = _metric(r, "Internet Banking Web", "time added per new connection")
    assert latency["after"] > latency["today"] + 30         # one more internet round trip
    assert r["verdict"] == "BLOCKED"


def test_signature_archive_and_hsm_load_for_swift():
    r = run("SWIFT Gateway", "RSA", "ML-DSA-65")
    archive = _metric(r, "SWIFT Alliance Access", "signature archive")
    assert archive["after"] > archive["today"] * 10         # 3309-byte signatures, kept 10 years
    hsm = r["impact"]["hsm"][0]
    assert hsm["touched"] and hsm["licensed"] == 250
    assert hsm["during_ops"] > hsm["today_ops"]             # dual signing during the parallel run
    assert hsm["moving_key_owners"] == ["SWIFT Alliance Access"]
    assert any(p["area"] == "hsm" for p in r["problems"])


def test_untouched_hsm_raises_no_capacity_problem():
    r = run("Core Banking", "ECDH", "X25519MLKEM768")
    assert not any(p["area"] == "hsm" for p in r["problems"])


def test_every_figure_has_a_basis_and_assumptions_are_printed():
    r = run("Mobile Banking API", "ECDH", "X25519MLKEM768")
    metrics = [m for a in r["impact"]["applications"] for m in a["metrics"]]
    assert metrics and all(m["basis"] in {"REFERENCE", "MODELLED", "MEASURED+MODELLED"} for m in metrics)
    assert any("not measurements" in a for a in r["impact"]["assumptions"])
    assert r["limits"]


@pytest.mark.parametrize("system", ["SWIFT Gateway", "Payment HSM", "Internet Banking", "Core Banking",
                                    "Branch Banking", "Mobile Banking API"])
def test_every_suggested_change_runs_on_every_system(system):
    for change in run(system)["suggested_changes"]:
        r = run(system, change["from_algo"], change["to_algo"])
        json.dumps(r)
        assert r["verdict"] in {"BLOCKED", "READY_WITH_UPDATES", "READY", "NOTHING_TO_CHANGE"}
        assert r["use_counts"]["MOVES"] + r["use_counts"]["COMPANION"] > 0


def test_a_system_without_the_source_algorithm_changes_nothing():
    r = run("Mobile Banking API", "3DES", "AES-256")
    assert r["verdict"] == "NOTHING_TO_CHANGE"
    assert not updates(r)


def test_simulation_does_not_mutate_its_inputs():
    e = _estate()
    before = json.dumps(e["twin"], sort_keys=True, default=str)
    rels = len(e["relationships"])
    run("SWIFT Gateway", "RSA", "ML-KEM-768")
    assert json.dumps(e["twin"], sort_keys=True, default=str) == before
    assert len(e["relationships"]) == rels


def test_live_samples_are_the_baseline_and_a_hot_host_is_flagged():
    perf = {"core-db": {"cpu_pct": {"value": 69.5}, "tls_handshake_ms": {"value": 4.2}, "state": "SAMPLED"}}
    r = run("Core Banking", "RSA", "ML-KEM-768", performance=perf)
    host = next(h for h in r["system"]["hosts"] if h["name"] == "core-db")
    assert host["live"]["cpu_pct"] == 69.5 and host["live"]["basis"] == "MEASURED"
    cpu = _metric(r, "Ledger Database", "host CPU")
    assert cpu["basis"] == "MEASURED+MODELLED" and cpu["today"] == pytest.approx(69.5, abs=0.5)
    probe = _metric(r, "Ledger Database", "TLS handshake time (agent probe)")
    assert probe["today"] == 4.2 and probe["basis"] == "MEASURED+MODELLED"
    # without a sample the base load is unknown, never assumed
    cold = run("Core Banking", "RSA", "ML-KEM-768")
    assert "live" not in next(h for h in cold["system"]["hosts"] if h["name"] == "core-db")
    assert _metric(cold, "Ledger Database", "handshake share of host CPU")["basis"] == "MODELLED"
