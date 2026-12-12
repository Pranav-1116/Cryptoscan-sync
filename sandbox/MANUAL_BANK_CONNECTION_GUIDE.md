# Enterprise Manual Bank Connection Runbook (Real-Bank Simulation)

This guide walks you through connecting CryptoScan to a bank estate **manually, step-by-step**, without any automatic code or pre-connected agents.

This mirrors the exact real-world process executed when deploying CryptoScan inside a real financial institution.

---

## Architecture: How Real Banks Connect to CryptoScan

```
┌────────────────────────────────────────────────────────────────────────┐
│                        STEP 1: CRYPTOSCAN CONSOLE                      │
│                                                                        │
│   Bank Security Administrator opens CryptoScan Console                 │
│   Navigates to Discovery → Cryptava agents → "Add a server"            │
│   Generates Single-Use Machine Enrolment Token & Agent ID              │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │ (Hands credentials to SysAdmin)
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│                  STEP 2: TARGET LINUX BANK SERVER                      │
│                                                                        │
│   Bank SysAdmin logs into target Linux server (SSH / Bastion):         │
│                                                                        │
│   $ cryptava enroll \                                                  │
│       --server http://cryptoscan-api:8010 \                            │
│       --agent-id mrdn-prod-dc1-swiftgw01 \                             │
│       --token tok_9x8a7b6c5d4e3f2...                                   │
│                                                                        │
│   Local Machine Operations:                                            │
│   1. Generates local Ed25519 keypair in /etc/cryptava/agent.key        │
│   2. Private key stays sealed on host; sends only Public Key + Token   │
│   3. Signs all observations locally using host key                     │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │ Signed Telemetry (Outbound HTTPS)
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│                      STEP 3: LIVE RE-PROJECTION                        │
│                                                                        │
│   1. CryptoScan verifies Ed25519 signature and burns the token.        │
│   2. Host displays ● LIVE with green status in Cryptava agents.        │
│   3. 6 BOMs (SBOM, CBOM, HBOM, NBOM, VBOM, TechBOM) populate live.    │
│   4. Operations → Runtime hosts streams live CPU, RAM & sockets.       │
└────────────────────────────────────────────────────────────────────────┘
```

---

## Step 1: Start the Raw Linux Bank Estate (Zero Pre-Connected Agents)

Start the sandbox with all automatic agents disabled:

```bash
SANDBOX_AGENTS=0 bash sandbox/run_sandbox.sh up
```

Verify that all 7 Linux bank servers are running with **NO AGENTS connected**:

```bash
bash sandbox/run_sandbox.sh agents check
```

**Expected Output:**
```text
BANK SERVER        AGENT
internet-banking   NO AGENT  (bash sandbox/run_sandbox.sh agents  — or Add a server in the console)
mobile-api         NO AGENT  (bash sandbox/run_sandbox.sh agents  — or Add a server in the console)
swift-gateway      NO AGENT  (bash sandbox/run_sandbox.sh agents  — or Add a server in the console)
legacy-branch      NO AGENT  (bash sandbox/run_sandbox.sh agents  — or Add a server in the console)
hsm-sim            NO AGENT  (bash sandbox/run_sandbox.sh agents  — or Add a server in the console)
core-banking-db    NO AGENT  (bash sandbox/run_sandbox.sh agents  — or Add a server in the console)
payments-bastion   NO AGENT  (bash sandbox/run_sandbox.sh agents  — or Add a server in the console)
```

---

## Step 2: Method 1 — Agentless Network Sweep (Outside-In Discovery)

In a real bank, before installing software on servers, security teams run an agentless network discovery sweep.

1. Open the CryptoScan console at `http://127.0.0.1:3003`.
2. Go to **Operations** → **Live scanners** (`/scanners`).
3. Select the **Network** workflow.
4. Set Target Range to: `10.210.0.0/29`.
5. Click **"Run Discovery Sweep"**.

CryptoScan will perform non-intrusive TCP handshakes and populate **NBOM** and **Certificates** with discovered bank endpoints.

---

## Step 3: Method 2 — Manual Host Agent Enrollment (Inside-Out Discovery)

For deep process memory maps, package databases, and cryptographic keys:

### 3.1 Issue a Machine Token in the Console
1. In CryptoScan, go to **Discovery** → **Cryptava agents** (`/cryptava`).
2. Click **"Add a server"**.
3. Enter the server name: `mrdn-prod-dc1-swiftgw01`.
4. Copy the generated **Agent ID** and **One-Time Enrollment Token**.

### 3.2 Manually Enroll the Bank Server
In your host terminal, run:

```bash
bash sandbox/run_sandbox.sh agents add swift-gateway <AGENT_ID> <TOKEN>
```

### 3.3 Verify Agent Registration
Check the agent status:
```bash
bash sandbox/run_sandbox.sh agents check
```

**Output:**
```text
BANK SERVER        AGENT
swift-gateway      CONNECTED (sample 2s ago)  [connected from the console]
```

In the web console:
* **Discovery → Cryptava agents:** `swift-gateway` turns **`● LIVE`**.
* **Operations → Runtime hosts:** Live CPU, Memory, Listening Sockets, and Crypto Libraries stream in.
* **Intelligence → Inventory:** The 6 BOMs (SBOM, CBOM, HBOM, NBOM, VBOM, TechBOM) populate with real Linux package and crypto data.

---

## Step 4: Method 3 — Air-Gapped / Offline File Ingestion (High-Security Vaults)

For isolated financial networks (such as offline HSM enclaves or SWIFT rooms):

1. Enter the bank server shell:
   ```bash
   docker exec -it cryptoscan-sbx-hsm-sim sh
   ```
2. Run standalone observation collection:
   ```sh
   python3 -m cryptava collect --output /tmp/hsm_observation.json
   ```
3. Exit and copy the file:
   ```bash
   docker cp cryptoscan-sbx-hsm-sim:/tmp/hsm_observation.json ./hsm_observation.json
   ```
4. Push the signed evidence file into CryptoScan's intake API:
   ```bash
   curl -X POST http://127.0.0.1:8010/api/v1/ingestion/observations \
     -H "Content-Type: application/json" \
     -d @hsm_observation.json
   ```

---

## Summary of Enterprise Real-Bank Readiness

| Capability | Supported | Production Bank Equivalent |
| :--- | :---: | :--- |
| **Pure Manual Mode** | ✅ Yes | Initial client bank onboarding |
| **Zero Pre-Connected Agents** | ✅ Yes | Fresh deployment without pre-existing agents |
| **One-Time Token Enrollment** | ✅ Yes | Zero-Trust key exchange protocol |
| **Full Linux Shell & Commands** | ✅ Yes | Standard Linux administration via SSH/systemd |
| **Agentless Subnet Scanning** | ✅ Yes | Perimeter & VLAN network vulnerability sweeps |
| **Air-Gapped Offline Ingestion** | ✅ Yes | Tier-0 SWIFT & HSM isolated vault data diodes |
