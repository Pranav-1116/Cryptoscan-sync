"""Run the seven Meridian sandbox servers' Cryptava agents without Docker.

Builds the servers (``meridian_hosts.build_all``) under ``--base`` and drives one real
Cryptava agent per server against a CryptoScan API:

* every ``--tick`` seconds: a heartbeat and a signed performance sample per agent;
* every ``--full`` seconds: a full signed collection (all six planes) per agent;
* a server whose file ``<base>/pause-<server>`` exists sends nothing, so the console can be
  watched noticing an agent that went silent.

Enrolment: an agent with no stored identity is enrolled and activated with a provisioning
credential (``--provision-key``: an admin API key, or ``"Bearer <session token>"``).

CPU and memory follow a smooth per-server load curve written into each server's ``/proc``
(the agent's sampler reads it like a real kernel's counters); everything else is what the
agent collects from the built filesystem.

    python sandbox/hosts/run_agents.py --server http://127.0.0.1:8010 \
        --provision-key "Bearer $TOKEN" --tick 30 --full 180
"""

from __future__ import annotations

import argparse
import math
import random
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "services" / "cryptava"))

import meridian_hosts as mh  # noqa: E402
from cryptava import agent  # noqa: E402
from cryptava.config import State, load_config  # noqa: E402
from cryptava.performance import Sampler  # noqa: E402

#: a server's typical CPU / memory level — the core ledger is busy, the HSM front is quiet
LOAD = {"swift-gateway": (38, 52), "payments-bastion": (8, 30), "internet-banking": (46, 61),
        "mobile-api": (41, 55), "core-db": (57, 72), "hsm-sim": (22, 34), "legacy-branch": (31, 64)}
TOTAL_KB = 65843204


class Load:
    """Cumulative /proc/stat counters following a smooth curve with noise."""

    def __init__(self, host: str):
        self.host, self.busy, self.idle = host, 0, 0
        self.rng = random.Random(host)

    def write(self, proc: Path, tick: int) -> None:
        cpu0, mem0 = LOAD.get(self.host, (30, 50))
        cpu = max(2.0, min(97.0, cpu0 + 15 * math.sin(tick / 5 + len(self.host)) + self.rng.uniform(-5, 5)))
        busy = int(400 * cpu / 100)
        self.busy += busy
        self.idle += 400 - busy
        (proc / "stat").write_text(f"cpu  {self.busy} 0 0 {self.idle} 0 0 0 0 0 0\n")
        mem = max(10.0, min(95.0, mem0 + 5 * math.sin(tick / 9) + self.rng.uniform(-2, 2)))
        (proc / "meminfo").write_text(f"MemTotal:       {TOTAL_KB} kB\nMemFree:        {int(TOTAL_KB * (1 - mem / 100) * 0.6)} kB\n"
                                      f"MemAvailable:   {int(TOTAL_KB * (1 - mem / 100))} kB\n")
        load = round(cpu / 25, 2)
        (proc / "loadavg").write_text(f"{load} {load * 0.9:.2f} {load * 0.8:.2f} 2/180 4242\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--server", default="http://127.0.0.1:8010")
    ap.add_argument("--base", default="/tmp/demo/hosts")
    ap.add_argument("--provision-key", default=None)
    ap.add_argument("--tick", type=int, default=60)
    ap.add_argument("--full", type=int, default=300)
    ap.add_argument("--once", action="store_true", help="one full collection per agent, then exit")
    args = ap.parse_args(argv)

    base = Path(args.base)
    configs = mh.build_all(base)
    agents = []
    for host, extra in configs.items():
        cfg = load_config(env={})
        cfg.update(extra)
        cfg.update({"server": args.server, "estate": "meridian-bank", "performance_scope": "host",
                    "tags": {"environment": "production-sandbox", "datacenter": "dc1"}})
        state = State(base / host / "state")
        if not state.identity():
            if not args.provision_key:
                print(f"{host}: not enrolled and no --provision-key given; skipped", flush=True)
                continue
            agent.enroll(cfg, state, agent_id=None, token=None, name=mh.AGENT_NAMES[host],
                         provision_key=args.provision_key)
            print(f"{host}: enrolled as {mh.AGENT_NAMES[host]}", flush=True)
        agents.append((host, cfg, state, Load(host)))

    samplers = {h: Sampler(cfg, agent.host_view(cfg), tls_probe=lambda a, p, t: None, hsm_probe=lambda a, p, t: None)
                for h, cfg, _, _ in agents}
    tick, last_full = 1, 0.0
    for h, cfg, _, load in agents:
        load.write(Path(cfg["proc"]), tick)
        samplers[h].sample()  # prime: the first sample has no interval to measure
    while True:
        tick += 1
        full = args.once or time.time() - last_full >= args.full
        for h, cfg, state, load in agents:
            if (base / f"pause-{h}").exists():
                continue
            try:
                load.write(Path(cfg["proc"]), tick)
                if full:
                    r = agent.run_once(cfg, state)
                    print(time.strftime("%H:%M:%S"), h, "collection", r.get("delivered"),
                          (r.get("response") or {}).get("state"), flush=True)
                else:
                    agent.heartbeat(agent.client_for(cfg, state.identity()), state.identity(), healthy=True, buffered=0)
                p = agent.send_performance(cfg, state, samplers[h])
                if not p.get("delivered"):
                    print(time.strftime("%H:%M:%S"), h, "performance not delivered", p.get("error"), flush=True)
            except Exception as exc:  # noqa: BLE001 - keep the other agents running
                print(time.strftime("%H:%M:%S"), h, "error", exc, flush=True)
        if args.once:
            return 0
        if full:
            last_full = time.time()
        time.sleep(args.tick)


if __name__ == "__main__":
    sys.exit(main())
