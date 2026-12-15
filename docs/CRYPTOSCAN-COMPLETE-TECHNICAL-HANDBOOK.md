# CryptoScan (ZELNX): Complete Technical Architecture, Execution Engine & Codebase Handbook

**Repository Snapshot:** `Pranav-1116/Cryptoscan-sync`  
**Base Commit:** `912856284d752706f222f46da65daf45b6b16126`  
**Working Branch:** `arena/bb5246d1-cryptoscan-sync`  
**Platform Version:** `1.0.0` | **Alembic Schema Head:** `0165_agent_unique_live_name.py`  
**Document Classification:** Durable Engineering Master Handover & Architectural Log  
**Snapshot Date:** 2026-12-08  

---

## Table of Contents

1. [Executive Summary, Platform Scope & Honesty Invariants](#1-executive-summary-platform-scope--honesty-invariants)
2. [End-to-End System Architecture](#2-end-to-end-system-architecture)
3. [Comprehensive Technology Stack Matrix](#3-comprehensive-technology-stack-matrix)
4. [User Personas & End-to-End Operational Journeys](#4-user-personas--end-to-end-operational-journeys)
5. [Scan Pipeline Execution Engine: Stage-by-Stage Deep Dive](#5-scan-pipeline-execution-engine-stage-by-stage-deep-dive)
6. [Discovery Sources, Collectors & Agent Architecture](#6-discovery-sources-collectors--agent-architecture)
7. [Live Ingestion, Digital Twin & Change Detection Pipeline](#7-live-ingestion-digital-twin--change-detection-pipeline)
8. [Evidence Integrity, Canonical Hashing & Asset Identity](#8-evidence-integrity-canonical-hashing--asset-identity)
9. [Normalization, Deterministic Policy, Drift & Quantum Classification](#9-normalization-deterministic-policy-drift--quantum-classification)
10. [The Six BOM Engines, Graph Analytics & What-If Simulation](#10-the-six-bom-engines-graph-analytics--what-if-simulation)
11. [API Layer, Frontend Console & Real-Time Event Delivery](#11-api-layer-frontend-console--real-time-event-delivery)
12. [Security Architecture, Process Isolation & Authorization](#12-security-architecture-process-isolation--authorization)
13. [Database Architecture, ORM Models & Alembic Migrations](#13-database-architecture-orm-models--alembic-migrations)
14. [Deployment Topologies, Operations & Runbooks](#14-deployment-topologies-operations--runbooks)
15. [Testing Framework, Quality Assurance & Qualification Status](#15-testing-framework-quality-assurance--qualification-status)
16. [Complete 57-Service Directory & Repository Map](#16-complete-57-service-directory--repository-map)
17. [Exhaustive 99-Surface Console Navigation & Feature Reference](#17-exhaustive-99-surface-console-navigation--feature-reference)
18. [Code-Reading Routes, Tracing & Debugging Guide](#18-code-reading-routes-tracing--debugging-guide)
19. [Technical Glossary & State Machine Registry Reference](#19-technical-glossary--state-machine-registry-reference)

---

## 1. Executive Summary, Platform Scope & Honesty Invariants

CryptoScan (internally code-named **ZELNX**) is an enterprise cryptographic posture management, inventory discovery, deterministic policy enforcement, and post-quantum cryptographic (PQC) migration platform designed for authorized financial, telecommunication, and enterprise estates.

```
+----------------------------------------------------------------------------------------------------+
|                                    CRYPTOSCAN CORE VALUE PIPELINE                                  |
|                                                                                                    |
|  [ Authorized Target ] ---> [ Discovery / Ingestion ] ---> [ Canonical Evidence & Hashing ]        |
|                                                                     |                              |
|  [ Console / BOMs / Alerts ] <--- [ Twin & Graph ] <--- [ Normalization, Policy, Drift, Quantum ]  |
+----------------------------------------------------------------------------------------------------+
```

### 1.1 What CryptoScan IS
* **Cryptographic Asset Inventory & Discovery:** Automated extraction and aggregation of cryptographic algorithms, key lengths, operational modes, digital certificates, protocols, hardware security modules (HSM) metadata, and cryptographic libraries across source code, binaries, host OS environments, network endpoints, and cloud infrastructure.
* **Deterministic Policy Engine:** Zero-AI, ruleset-driven evaluation of cryptographic configurations against baseline industry standards (NIST SP 800-131A/52/57, PCI-DSS v4.0, FIPS 140-2/3, CNSA 1.0/2.0, HIPAA) and regional banking mandates (Bahrain CBB, Qatar QCB, Saudi SAMA, UAE NESA).
* **Six Interconnected BOM Projections:** Dynamic, evidence-grounded projection of CBOM (Crypto), SBOM (Software), HBOM (Hardware), NBOM (Network), VBOM (Vendor), and TechBOM (Unified Technology).
* **Tamper-Evident Evidence Logging:** Cryptographically linked SHA-256 evidence hash chains anchoring every observation to its exact provenance, scan session, and agent signature.
* **Post-Quantum Cryptography (PQC) Assessment:** Automated classification of algorithms into Shor-vulnerable, Grover-marginal, and Quantum-resistant categories, calculating migration blast radiuses and migration wave schedules.

### 1.2 What CryptoScan Is NOT (Platform Boundaries)
As explicitly codified in `shared/shared_models/shared_models/platform_scope.py` and `capability_boundaries.py`:
* **Not a General SAST Tool:** It does not analyze general code quality, business logic vulnerabilities, SQL injections, or non-cryptographic OWASP Top 10 flaws.
* **Not an Exploitation or Penetration Testing Tool:** It performs observation, static extraction, and safe protocol handshakes; it never launches attacks or attempts private key recovery.
* **No Private Key Ingestion:** The platform explicitly refuses to capture, store, or transmit private keys. Findings store only public metadata (algorithm, key length, curve, expiry, purpose).
* **Not an AI-Decided Black Box:** Policy verdicts, compliance states, and risk scores are 100% deterministic and auditable.
* **Not a Magic Scanner:** Static code references do not prove runtime execution; registered OS kernel algorithms do not prove active network listener use; declared vendor compliance does not prove deployed operational posture.

### 1.3 Honesty Invariants
1. **Unknown is never zero:** An uninspected system or missing data source yields an `UNKNOWN` or `UNCOVERED` state, never a clean pass.
2. **Absence of findings is not proof of safety:** A scan that encounters an unparseable file or skipped plane records coverage loss.
3. **Declared is not Observed:** Imported CMDB records or vendor declarations are tagged `IMPORTED` and never elevated to `OBSERVED`.
4. **Administrative resolution is not physical remediation:** Marking a finding "Resolved" in the UI only changes administrative state; the drift engine requires fresh evidence to transition a finding to `VERIFIED`.

---

## 2. End-to-End System Architecture

CryptoScan is structured as a modular monolithic repository comprising 57 service packages, a unified shared core (`shared_models`, `shared_config`, `shared_logging`), a high-performance React/TypeScript console, and dedicated host collector agents.

```
                                      AUTHORIZED ENTERPRISE ESTATE
  +--------------------------------------------------------------------------------------------------+
  |  Source Repositories  |  Linux Servers / Containers  |  Network Endpoints  |  Cloud Accounts     |
  +--------------------------------------------------------------------------------------------------+
             |                                 |                       |                  |
             v                                 v                       v                  v
  [ Git Clone / Local Path ]         [ Cryptava Host Agent ]    [ TLS Handshake ]  [ Cloud API Read ]
             |                       (Ed25519 Signed Obs.)             |                  |
             |                                 |                       |                  |
             v                                 +-----------+-----------+------------------+
   [ API Admission Gate ]                                  |
   (Path check, Safe-scan)                                 v
             |                              POST /api/v1/ingestion/observations
             v                                             |
   [ Redis Job Queue ]                                     v
             |                              +------------------------------------+
             v                              | Ingestion Controller               |
  +---------------------+                   | - Ed25519 Signature Verification   |
  | Worker Pipeline     |                   | - Server-Side Graph Hash Compare   |
  | (12 Execution       |                   | - Contributor Slice Isolation      |
  |  Stages)            |                   +------------------------------------+
  +----------+----------+                                  |
             |                                             v
             |                              +------------------------------------+
             |                              | Live Estate Twin Engine            |
             |                              | - Change Feed Generation           |
             |                              | - 6-BOM On-Demand Projections      |
             |                              | - Attack Pattern Correlation       |
             |                              +------------------------------------+
             |                                             |
             +---------------------+-----------------------+
                                   |
                                   v
             +---------------------------------------------------+
             |               PERSISTENCE & STORAGE               |
             |  PostgreSQL 15+ (RLS Multi-Tenancy, 108 Models)   |
             |  Redis 7+ (Job Queue, Realtime SSE/PubSub)        |
             |  MinIO / S3 (Object Evidence Store)               |
             |  Neo4j 5.26 (Optional Graph Engine)               |
             +-------------------------+-------------------------+
                                       |
                                       v
             +---------------------------------------------------+
             |            FastAPI Application Server             |
             |  - 150 Router Modules                             |
             |  - RBAC / ABAC / Multi-Tenant Isolation           |
             |  - W3C Trace Context & Audit Chain Logging        |
             +-------------------------+-------------------------+
                                       |
                   +-------------------+-------------------+
                   |                                       |
                   v                                       v
     [ React 18 / Vite Console ]              [ CI/CD & Automation Gate ]
     (99 Classified UI Surfaces)              (CLI, Webhooks, SIEM/ITSM)
```

### 2.1 Logical Component Distribution
* **Control Plane (`services/control_plane`, `services/api`):** Admission policies, job dispatching, safe-scan root enforcement, emergency stops, tenant isolation, and identity management.
* **Worker Execution Plane (`services/worker`):** Asynchronous background job consumer processing the 12-stage cryptographic scan pipeline inside ephemeral workspaces.
* **Collection Plane (`services/scanner`, `services/cryptava`, `services/network_scanner`, `services/cloud_scanner`, `services/binary_intelligence`, `services/os_intelligence`):** Specialized static and dynamic inspectors producing structured findings.
* **Evidence & Normalization Plane (`services/evidence`, `services/normalization`):** Canonical JSON serialization, SHA-256 hash chaining, algorithm alias resolution, and registry mapping.
* **Intelligence & Policy Plane (`services/policy`, `services/drift`, `services/quantum`, `services/graph_engine`, `services/cbom`):** Deterministic YAML policy evaluation, baseline drift verification, Shor/Grover quantum risk classification, and graph relationship analysis.
* **Presentation & Ingestion Plane (`services/api`, `frontend`):** REST API endpoints, Server-Sent Events (SSE), WebSockets, and React Single Page Application (SPA).

---

## 3. Comprehensive Technology Stack Matrix

| Subsystem | Primary Technologies | Key Files / Configuration | Operational Role & Production Caveats |
|---|---|---|---|
| **API Server** | Python 3.11+, FastAPI, Uvicorn, Pydantic v2 | `services/api/api/main.py`, `requirements.txt` | Core REST interface; exposes ~150 router modules. Bound to Uvicorn with structured JSON logging and W3C trace context. |
| **Worker Engine** | Python 3.11+, Multiprocessing, Threading | `services/worker/worker/core/job_consumer.py`, `pipeline/pipeline_runner.py` | Consumes queued scan jobs from Redis; executes 12-stage pipeline with strict sandboxing and atomic database commits. |
| **Frontend Console** | React 18.3, TypeScript 5.6, Vite 8.3, React Router v7, TanStack Query, Zustand | `frontend/package.json`, `frontend/src/App.tsx`, `frontend/vite.config.ts` | Single Page Application with 99 classified surfaces, dark/light themes, English/Arabic RTL localization, and SSE realtime streaming. |
| **Primary Database** | PostgreSQL 15+ (with Row-Level Security) | `services/database/db/`, `services/database/migrations/` | Relational store for 108 ORM models, 165 Alembic migrations (head `0165`). Multi-tenant isolation enforced via RLS policies. |
| **Message Queue / Cache** | Redis 7+ (Alpine) | `docker-compose.yml`, `shared/shared_config/` | Job queue (`cryptoscan:jobs`), real-time pub/sub event distribution, rate limiting, and session state. TLS and ACLs required in production. |
| **Graph Database (Optional)** | Neo4j 5.26 (Community/Enterprise) | `services/graph_engine/`, `docker-compose.yml` | Graph store for deep dependency traversal, cascade failure simulation, and blast radius analysis. In-memory fallback available. |
| **Object Storage** | MinIO / AWS S3 / Azure Blob | `services/evidence/`, `deploy/stack/` | Storage for raw scan artifacts, evidence packs, and export files. Requires verified TLS and explicit tenant prefixing. |
| **Host Agent** | Python 3.9+, Ed25519 Cryptography | `services/cryptava/`, `services/agent/` | Linux host daemon collecting 6 planes of crypto evidence, signing observations with local Ed25519 private keys. |
| **Deterministic Policy** | PyYAML, Python AST | `services/policy/rule_definitions/`, `policy/core/evaluator.py` | 63 YAML rules across 11 packs; zero AI dependencies; evaluates evidence against strict condition trees. |
| **Sandboxing** | Linux Seccomp, Prctl, Rlimit | `services/scanner/scanner/core/seccomp_guard.py` | Syscall denylist on x86_64/aarch64 for untrusted scanner child processes; closes non-UNIX sockets; fail-open with explicit warning report. |
| **CI/CD & Gate** | Shell, Python CLI, GitHub Actions | `scripts/ci_gate.py`, `.github/workflows/` | Automated PR gating, policy verification, schema validation, and preflight release testing. |
| **Reference Enterprise Stack** | Kafka 3.8, Cassandra, Elasticsearch 8, Prometheus, Grafana, OpenTelemetry, Vault, Envoy | `deploy/stack/docker-compose.stack.yml` | Staged reference architecture for high-throughput enterprise deployments. Not required for base operations. |

---

## 4. User Personas & End-to-End Operational Journeys

### 4.1 Persona 1: Platform Administrator & Systems Operator
* **Objective:** Deploy, bootstrap, configure tenant boundaries, enroll host agents, manage cryptographic keys, and ensure 24x7 platform resilience.
* **Step-by-Step Flow:**
  1. **Infrastructure Provisioning:** Deploys PostgreSQL 15+, Redis 7+, and optional S3/Neo4j infrastructure using approved infrastructure-as-code.
  2. **Database Migration:** Executes `alembic upgrade head` (verifying head `0165_agent_unique_live_name.py`). Grants runtime permissions to non-superuser application role.
  3. **Platform Bootstrap:** Executes admin bootstrap script to create the initial root tenant and administrative credentials; enables MFA and OIDC/SAML federated identity.
  4. **Target Authorization:** Defines allowed source-code roots (`ALLOWED_SCAN_ROOTS`) and registers authorized IP/subnet ranges for network scanning.
  5. **Agent Enrollment:** Generates a single-use enrollment token in `/infrastructure/agents`. Installs Cryptava on target Linux hosts; agent generates local Ed25519 keypair and registers public key with API.
  6. **Health & Liveness Monitoring:** Monitors `/health`, `/readyz`, `/metrics`, and `/system-health` for queue lag, worker liveness, and database connection pooling.

### 4.2 Persona 2: Security Analyst & Cryptographic Engineer
* **Objective:** Discover cryptographic inventory across repositories and live hosts, identify weak algorithms, triage findings, and track remediation.
* **Step-by-Step Flow:**
  1. **Job Initiation:** Submits a source repository scan via the console (`/scans/new`) or CLI. Selects target repository, branch, and enabled policy packs.
  2. **Real-Time Observation:** Watches stage-by-stage pipeline execution via Server-Sent Events (SSE) on the scan progress view.
  3. **Inventory Exploration:** Navigates to `/assets` and `/crypto-assets` to review discovered cryptographic facts (e.g., `AES-128-CBC`, `RSA-1024`, `MD5`).
  4. **Finding Triage:** Reviews policy failures on `/findings`. Inspects exact source location (file path, line range), code snippet context, rule rationale, and assigned severity.
  5. **Remediation Assignment:** Assigns findings to engineering owners, sets target remediation dates, or generates Jira/ServiceNow tickets via `/remediation`.

### 4.3 Persona 3: Compliance Officer & Cryptographic Auditor
* **Objective:** Validate organizational compliance against regulatory mandates, inspect tamper-evident audit logs, and export verifiable CBOM artifacts.
* **Step-by-Step Flow:**
  1. **Policy Pack Selection:** Configures active policy packs in `/policy-packs` (e.g., PCI-DSS v4.0 Requirement 3, NIST SP 800-131A, SAMA Cyber Security Framework).
  2. **Compliance Dashboard Review:** Evaluates compliance scores and gap matrices on `/compliance` and `/regulations`.
  3. **Evidence Integrity Verification:** Navigates to `/evidence` to verify the SHA-256 hash chain of a specific scan session. Validates manifest consistency and canonical serialization.
  4. **BOM Generation & Export:** Exports CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) via `GET /api/v1/estate/evidence/boms/cbom/export?fmt=cyclonedx` for external regulatory submission.
  5. **Audit Chain Inspection:** Reviews immutable audit trail on `/security-center` to confirm no administrative tampering of scan records.

### 4.4 Persona 4: DevSecOps Engineer & Application Developer
* **Objective:** Embed cryptographic policy gates into CI/CD pipelines, prevent weak cryptography from entering codebases, and remediate pull request violations.
* **Step-by-Step Flow:**
  1. **CI Pipeline Integration:** Adds `python scripts/ci_gate.py --repo . --policy-pack baseline` to GitHub Actions / GitLab CI workflows.
  2. **Pre-Commit / PR Scanning:** Scanner parses modified source files, identifies newly introduced cryptographic calls, and checks against admission policy.
  3. **Automated Gating:** If a blocking violation is detected (e.g., hardcoded DES key, MD5 for digital signatures), CI gate exits with non-zero code and posts a PR comment detailing the violation and recommended fix.
  4. **Developer Remediation:** Developer replaces weak primitive with modern approved algorithm (e.g., `AES-256-GCM`), pushes update, and CI gate passes.

### 4.5 Persona 5: Threat Analyst & Incident Responder
* **Objective:** Detect unexpected or unauthorized cryptographic changes across live infrastructure and correlate potential cryptographic compromise.
* **Step-by-Step Flow:**
  1. **Live Change Feed Monitoring:** Observes real-time change stream on `/estate-change-feed` as Cryptava agents report hourly observations.
  2. **Threat Pattern Analysis:** Reviews `/threat-correlation` where the pattern engine correlates multi-host anomalies over sliding time windows.
  3. **Level 0-4 Investigation:**
     * Level 0: Expected routine rotation.
     * Level 1: Unexpected new certificate or cipher suite on an internal endpoint.
     * Level 2: Suspicious downgrade to deprecated cipher or sudden key size reduction.
     * Level 4: Coordinated multi-system cryptographic posture degradation.
  4. **Drift Verification:** Inspects whether previously reported remediations remain verified or have regressed (`CONDITION_PRESENT`).

### 4.6 Persona 6: Post-Quantum Cryptography (PQC) Migration Lead
* **Objective:** Assess enterprise quantum risk exposure, identify Shor/Grover vulnerable algorithms, and plan migration waves.
* **Step-by-Step Flow:**
  1. **Quantum Posture Assessment:** Reviews executive quantum summary on `/quantum-readiness` and `/pqc-migration`.
  2. **Vulnerability Categorization:** Filters inventory by classification (`SHOR_VULNERABLE` [RSA, ECC, DH], `GROVER_MARGINAL` [AES-128], `QUANTUM_RESISTANT` [AES-256, SHA-384, ML-KEM, ML-DSA]).
  3. **Blast Radius & Dependency Analysis:** Uses the graph engine on `/pqc-blast-radius` to trace upstream and downstream dependencies of legacy public-key algorithms.
  4. **Migration Wave Planning:** Generates phased transition plans on `/pqc-wave-planner`, prioritizing public-facing TLS listeners and long-lived root certificates.

---

## 5. Scan Pipeline Execution Engine: Stage-by-Stage Deep Dive

The source repository scan pipeline is orchestrated by `PipelineRunner` in `services/worker/worker/pipeline/pipeline_runner.py`. While legacy module docstrings describe an 8-stage flow, the executable truth defined in `EXECUTION_STAGES` contains **12 distinct, sequential stages**.

```
+----------------------------------------------------------------------------------------------------+
|                                THE 12 WORKER PIPELINE EXECUTION STAGES                             |
|                                                                                                    |
|  [1. CLONE] --------> [2. LANGUAGE_DETECT] ---> [3. SCAN] ----------> [4. EVIDENCE]               |
|                                                                              |                     |
|  [8. DRIFT] <-------- [7. POLICY] <------------ [6. NORMALIZE] <----- [5. LOAD]                    |
|       |                                                                                            |
|       v                                                                                            |
|  [9. QUANTUM] ------> [10. GATE] -------------> [11. CBOM] ---------> [12. ALERT]                  |
+----------------------------------------------------------------------------------------------------+
```

### 5.1 Admission, Enqueueing & Execution Gating
1. **API Admission:** When a scan is requested (`POST /api/v1/scans`), the API validates target repository path against `ALLOWED_SCAN_ROOTS`, checks tenant quotas, and enqueues a job payload onto Redis list `cryptoscan:jobs`.
2. **Worker Dequeue:** `JobConsumer` in `services/worker/worker/core/job_consumer.py` pops the job and passes it to `JobExecutor`.
3. **Execution Gate Revalidation (`services/worker/worker/core/execution_gate.py`):** Before executing any code, the worker re-evaluates:
   * Emergency stop flags in the control plane.
   * Target containment (verifying path has not been symlinked outside allowed roots).
   * Active execution lease validity.
   * **Fail-Closed Guarantee:** If the control plane database is unreachable during gating, the job is immediately aborted and marked `REFUSED`.

### 5.2 Stage-by-Stage Implementation Breakdown

#### Stage 1: `clone`
* **Implementation:** `services/worker/worker/pipeline/stage_clone.py`, `worker/workspace/`
* **Actions:** Prepares an isolated ephemeral directory. For local repositories, performs a safe shallow copy; for remote Git targets, performs authenticated shallow clone of target commit/branch.
* **Failure Handling:** Ephemeral workspace is created per run; clone always re-executes on retry.

#### Stage 2: `language_detect`
* **Implementation:** `services/scanner/scanner/core/language_detector.py`
* **Actions:** Inspects directory tree, file extensions, shebangs, and package manifests (e.g., `pom.xml`, `package.json`, `go.mod`, `Cargo.toml`). Returns a list of detected language families to optimize parser dispatch.

#### Stage 3: `scan`
* **Implementation:** `services/scanner/scanner/core/engine.py`, `scanner/parsers/`, `scanner/detectors/`
* **Actions:** Dispatches language-specific AST and pattern parsers across all target files.
* **Scope Resolution:** System scopes and asset boundaries are fully resolved *before* findings are passed to evidence hashing.
* **Seccomp Isolation:** Linux child parsing processes run under seccomp syscall denylist filters (`seccomp_guard.py`).
* **Test Code Handling:** Test files are scanned by default and tagged with `origin: test`. If `CRYPTOSCAN_EXCLUDE_TESTS=1`, test files are skipped.

#### Stage 4: `evidence`
* **Implementation:** `services/evidence/evidence/core/pipeline.py`, `evidence/hashing/`
* **Actions:** Transforms raw scanner findings into immutable evidence items.
* **Canonicalization:** Invokes `canonical_serializer.py` to recursively strip volatile fields (`evidence_id`, `created_at`, `scan_timestamp`, `finding_id`).
* **Hash Chaining:** Calculates content hashes and builds the SHA-256 evidence chain linking back to `scan_session_id`.

#### Stage 5: `load`
* **Implementation:** `services/database/db/loader/`, `db/repositories/scan_repository.py`
* **Actions:** Opens an owned database transaction. Writes scan session records, system entities, raw findings, and evidence manifests into PostgreSQL.
* **Atomicity:** Any unhandled exception triggers full database rollback; progress state is tracked via an independent short-lived session.

#### Stage 6: `normalize`
* **Implementation:** `services/normalization/normalization/core/engine.py`, `processor.py`
* **Actions:** Feeds raw algorithm strings (e.g., `AES128_CBC`, `Rijndael`, `sha-256`) through the canonical alias matching engine and resolves them against `algorithm_registry.py`. Enriches findings with standard key lengths, block sizes, and cryptographic primitives.

#### Stage 7: `policy`
* **Implementation:** `services/policy/policy/core/evaluator.py`
* **Actions:** Loads active YAML rule definitions across enabled policy packs. Evaluates deterministic conditions against normalized findings. Emits `PASS`, `FAIL`, or `WARN` per rule along with remediation guidelines. Exceptions during rule evaluation yield `WARN` and log diagnostics.

#### Stage 8: `drift`
* **Implementation:** `services/drift/drift/core/verification.py`
* **Actions:** Compares current scan findings against previous baseline scan for the same system. Identifies newly introduced findings, vanished findings, and evaluates whether administratively resolved findings are physically `VERIFIED` or remain `CONDITION_PRESENT`.

#### Stage 9: `quantum`
* **Implementation:** `shared/shared_models/shared_models/quantum_classify.py`
* **Actions:** Evaluates every normalized cryptographic fact against Shor/Grover vulnerability criteria. Flags public-key algorithms for quantum risk and assigns PQC readiness tiers.

#### Stage 10: `gate`
* **Implementation:** `services/worker/worker/pipeline/stage_gate.py`
* **Actions:** Evaluates scan-level pass/fail criteria (e.g., maximum allowed critical findings, prohibited algorithms). Sets overall scan status to `COMPLETED_PASSED` or `COMPLETED_FAILED`.

#### Stage 11: `cbom`
* **Implementation:** `services/cbom/cbom/core/builder.py`
* **Actions:** Assembles the source-level Cryptographic Bill of Materials (CBOM) representing all cryptographic components discovered in this specific scan session. Stamped with explicit coverage boundaries.

#### Stage 12: `alert`
* **Implementation:** `services/worker/worker/pipeline/stage_alert.py`, `services/notifications/`
* **Actions:** Evaluates notification triggers for critical policy violations or gate failures. Dispatches Webhooks, SSE events, and SMTP notifications as configured. Closes job execution.

### 5.3 Checkpointing, Serialization Limits & Recovery
* **Checkpoint Serialization Cap:** Stage state is checkpointed in job progress up to a maximum limit of **2,000,000 JSON characters** (`MAX_CHECKPOINT_BYTES`).
* **Oversized State Handling:** If a checkpoint's serialized payload exceeds 2,000,000 bytes, the snapshot is discarded, and any future retry of the job will restart from the beginning rather than corrupting state.
* **Stage Fingerprinting:** Checkpoints include a cryptographic hash of the `EXECUTION_STAGES` list. If the code is updated and the stage sequence changes, old checkpoints are automatically invalidated.
* **Public Error Scrubbing:** If a stage fails, public API error responses reveal only the failed stage name and sanitized message; detailed SQL parameters, tracebacks, and internal paths are scrubbed and logged exclusively to secure worker logs.

---

## 6. Discovery Sources, Collectors & Agent Architecture

```
+----------------------------------------------------------------------------------------------------+
|                                    CRYPTOSCAN DISCOVERY MATRIX                                     |
|                                                                                                    |
|  [ Source Code & Config ]   ---> AST & Regex Parsers (15+ Languages)                               |
|  [ Linux Host OS ]          ---> Cryptava Agent (6 Observation Planes)                             |
|  [ Network Endpoints ]      ---> TLS Handshake Prober & Cert Chain Validator                       |
|  [ Cloud Infrastructure ]   ---> Read-Only Cloud APIs (AWS/Azure/GCP KMS & Certs)                  |
|  [ Compiled Binaries ]      ---> Static Format Parsers (ELF, PE, Mach-O)                           |
|  [ OS Kernel Subsystem ]    ---> Linux /proc/crypto & AF_ALG Registrations                         |
|  [ OT & Telecom Systems ]   ---> Specialized Protocol Decoders (3GPP, SCADA)                       |
+----------------------------------------------------------------------------------------------------+
```

### 6.1 Cryptava Linux Host Agent (`services/cryptava/`)
Cryptava is a dedicated, secure Linux host collection agent written in Python 3.9+. It operates as an unprivileged or minimally privileged system daemon on authorized Linux servers.

#### Cryptava Enrollment Handshake
1. **Token Generation:** Administrator generates a single-use enrollment token in the CryptoScan console.
2. **Keypair Generation:** On first boot, Cryptava generates an internal **Ed25519 keypair**. The private key is saved with permissions `0600` at `/etc/cryptava/agent.key` and never leaves the host.
3. **Activation Request:** Cryptava calls `POST /api/v1/agents/activate` presenting the one-time token and its Ed25519 public key.
4. **Machine Credential Issuance:** API validates the token, registers the agent's unique name and public key, and issues a scoped API bearer token.
5. **Signed Observation Cycle:** All future observation uploads are signed using the host's private key.

#### The 6 Evidence Planes of Cryptava
1. **Package Plane (`collectors/packages.py`):** Inspects RPM, DEB, and APK package databases for installed crypto libraries (OpenSSL, GnuTLS, NSS, Libgcrypt, BouncyCastle).
2. **Process & Memory Map Plane (`collectors/processes.py`):** Scans `/proc` process maps to identify running binaries with dynamically linked or mapped cryptographic shared objects. Excludes command-line arguments to prevent credential leakage.
3. **Certificate & Key Store Plane (`collectors/certificates.py`):** Scans system trust stores (`/etc/ssl/certs`, `/etc/pki/tls`), Java KeyStores (JKS), and web server directories for public X.509 certificates and CSRs. Explicitly ignores private key files (`*.key`, `*.pem` containing `PRIVATE KEY`).
4. **Listener & Network Plane (`collectors/listeners.py`):** Inspects active listening sockets (`ss`/`netlink`), identifying local TLS/SSH services and bound ports. (Can be restricted/disabled via config).
5. **Hardware & Trust Device Plane (`collectors/hardware.py`):** Reads `/sys/class/tpm`, `/dev/tpmrm0`, and PKCS#11 token registries for hardware root-of-trust metadata.
6. **CMDB Asset Import Plane (`collectors/asset_record.py`):** Reads an optional static bank-provided file `/etc/cryptava/asset-record.json` to import hardware serials, data center rack IDs, and supplier contracts. Tagged as `IMPORTED` evidence.

#### Operational Timing & Commands
* **Full Collection:** Runs hourly by default; assembles all 6 planes into a signed payload.
* **Heartbeat:** Runs every 60 seconds; sends lightweight health ping.
* **Performance Sample:** Runs every 60 seconds; samples CPU/memory footprint of the agent itself.
* **CLI Commands:**
  ```sh
  cryptava collect       # Gathers local evidence and prints JSON without transmitting
  cryptava status        # Displays enrollment status, public key, and last report time
  cryptava run --once    # Executes a single collection and upload cycle
  cryptava perf --print  # Displays local agent resource consumption metrics
  ```

### 6.2 Transport Agent (`services/agent/agent/runner.py`) vs Cryptava
* **Crucial Architectural Difference:** `services/agent/` is a **pure file transport agent**, not a collector.
* It monitors a local directory for pre-generated collector JSON files, merges them, optionally attaches an Ed25519 signature, and posts them to `/api/v1/ingestion/observations`.
* It maintains a local hash cache (`.agent_hash_cache`) and skips network transmission if local files are unchanged.
* It does *not* execute package queries, socket probes, or process scans.

### 6.3 Network, Cloud, Binary & OS Intelligence Collectors
* **Network Scanner (`services/network_scanner/`):** Connects to authorized IP/port endpoints, performs TLS handshakes, enumerates supported cipher suites (including deprecated SSLv3/TLS 1.0/1.1), extracts full X.509 certificate chains, and checks SAN/expiry.
* **Cloud Scanner (`services/cloud_scanner/`):** Uses read-only cloud IAM credentials to query AWS KMS, Azure Key Vault, and GCP Cloud KMS for key metadata, rotation policies, and managed certificate statuses.
* **Binary Intelligence (`services/binary_intelligence/`):** Statically inspects ELF, PE, Mach-O, and Java JAR binaries for embedded cryptographic signatures, OpenSSL symbols, and static cryptographic algorithm constants. Does not execute the binary.
* **OS & Kernel Intelligence (`services/os_intelligence/`):** Parses `/proc/crypto` and Linux crypto API registrations (AF_ALG) to inventory active kernel ciphers, digest algorithms, and cryptographic driver accelerators.

---

## 7. Live Ingestion, Digital Twin & Change Detection Pipeline

Live infrastructure state is continuously ingested via `POST /api/v1/ingestion/observations` in `services/api/api/routers/ingestion.py`.

```
[ Cryptava Host Agent / Transport Agent ]
                 |
                 v  POST /api/v1/ingestion/observations
  +-------------------------------------------------------------+
  | Ingestion Controller                                        |
  | 1. Validate payload schema & enforce max upload bounds      |
  | 2. Verify Ed25519 signature against registered agent key    |
  | 3. Compute deterministic server-side state graph hash       |
  | 4. Compare with previously stored state hash                |
  +-------------------------------------------------------------+
                 |
        +--------+--------+
        |                 |
  [ State Hash MATCH ]    [ State Hash CHANGED / FIRST_BASELINE ]
        |                 |
        v                 v
  +---------------+  +------------------------------------------+
  | NO_CHANGE     |  | CHANGED / BASELINE                       |
  | - Return 200  |  | - Run estate discovery & update twin     |
  | - Update      |  | - Commit new evidence & catalog records  |
  |   heartbeat   |  | - Append to estate change feed           |
  | - Skip DB run |  | - Recompute 6-BOM projections            |
  +---------------+  +------------------------------------------+
```

### 7.1 Ingestion Controller & Signature Verification
1. **Schema Validation:** Ingestion requests conform to `ObservationPayload` containing estate ID, contributor ID, timestamps, assets, evidence items, relationships, and collector completeness reports.
2. **Signature Enforcement:**
   * If `CRYPTOSCAN_REQUIRE_SIGNED_OBSERVATIONS=1`, the API extracts the signature header, looks up the contributor's enrolled Ed25519 public key in PostgreSQL, and cryptographically verifies the raw payload bytes.
   * If signature verification fails, the request is rejected with `401 Unauthorized` (`SIGNATURE_INVALID`).
   * If signed observations are optional, unverified payloads are accepted but marked `SIGNATURE_UNVERIFIED`.
3. **Server-Side Hash Computation:** The platform independently normalizes the graph payload and calculates its own SHA-256 state hash. The client-provided hash is compared, but the server hash is authoritative.

### 7.2 Named Contributor Slicing
* In a multi-host enterprise estate, observations are submitted by distinct named contributors (e.g., `srv-core-bank-01`, `srv-payment-gw-02`).
* An observation from a named contributor replaces **only that contributor's slice** of the digital twin graph, preserving data from other reporting hosts.
* Generic or estate-wide imports follow full estate replacement rules.

### 7.3 Change Detection & State Transitions
* **`FIRST_BASELINE`:** First observation received for an estate. Triggers full graph initialization, catalog creation, baseline evidence persistence, and initial BOM generation.
* **`CHANGED`:** Server-side hash differs from prior hash. Triggers estate update, records discrete delta events in the change feed, and updates live twin projections.
* **`NO_CHANGE`:** Server-side hash matches prior hash. Returns HTTP 200 with `stored: false`. Updates agent liveness heartbeat timestamp without executing expensive database graph re-indexing.
* **`COVERAGE_DEGRADED`:** If a contributor reports fewer planes as `COMPLETE` than previously observed, the system records a coverage degradation warning rather than assuming removed components were safely decommissioned.

### 7.4 Live Ingestion Management Endpoints
* `GET /api/v1/ingestion/live/status`: Returns estate connectivity health (`LIVE`, `STALE`, `NEVER_CONNECTED`).
* `POST /api/v1/ingestion/live/compact`: Administrative maintenance endpoint to compact historical observation history. Defaults to `dry_run: true` for operator safety.

### 7.5 Attack Pattern Correlation Engine (`shared_models/attack_patterns.py`)
The threat correlation engine monitors the live estate change feed over sliding time windows and categorizes anomalies into five strict levels:
* **Level 0 (Normal Change):** Standard, policy-compliant cryptographic updates (e.g., scheduled certificate renewal with identical RSA-4096 parameters).
* **Level 1 (Unexpected Change):** Unannounced modification of cipher suites or certificates outside scheduled maintenance windows.
* **Level 2 (Suspicious Activity):** Cryptographic downgrade (e.g., endpoint switching from TLS 1.3 with AES-256-GCM to TLS 1.2 with 3DES/RC4, or certificate key length reduced from 2048 to 1024 bits).
* **Level 3 (Incident Responder Assigned):** Reserved exclusively for human incident responders. The automated engine **never** automatically assigns Level 3.
* **Level 4 (Multi-Pattern Correlation):** Detection of two or more independent Level 2 suspicious patterns across related systems within the correlation window.

---

## 8. Evidence Integrity, Canonical Hashing & Asset Identity

```
+----------------------------------------------------------------------------------------------------+
|                               EVIDENCE CANONICALIZATION & HASH CHAIN                               |
|                                                                                                    |
|   Raw Finding Dict ---> [ Canonical Serializer ] ---> Deterministic JSON Bytes                     |
|                         (Strips: evidence_id,                               |                      |
|                          created_at,                                        v                      |
|                          scan_timestamp,                            [ SHA-256 Hash ]               |
|                          finding_id)                                        |                      |
|                                                                             v                      |
|                                                                     content_hash[n]                |
|                                                                             |                      |
|   scan_session_id + content_hash[0] --------------> SHA-256 -------------> chain_hash[0]          |
|                                                                             |                      |
|   chain_hash[0]   + content_hash[1] --------------> SHA-256 -------------> chain_hash[1]          |
|                                                                             |                      |
|   chain_hash[n-1] + content_hash[n] --------------> SHA-256 -------------> chain_hash[n]          |
+----------------------------------------------------------------------------------------------------+
```

### 8.1 Canonical JSON Serialization (`services/evidence/evidence/hashing/canonical_serializer.py`)
To ensure deterministic hashing across different platforms, architectures, and Python versions, the canonical serializer applies strict normalization rules:
1. **Volatile Field Stripping:** Recursively removes runtime-generated identifiers and timestamps: `evidence_id`, `created_at`, `scan_timestamp`, and `finding_id`.
2. **Key Sorting:** Dictionaries are sorted lexicographically by UTF-8 byte order.
3. **Data Type Normalization:**
   * Floats formatted with standard precision.
   * Strings encoded in UTF-8 without byte-order marks.
   * Null values preserved as explicit `null`.
   * Boolean values formatted as lowercase `true` / `false`.
4. **Whitespace Elimination:** No spaces after separators (separators: `(',', ':')`).

### 8.2 Tamper-Evident SHA-256 Hash Chain (`services/evidence/evidence/hashing/chain_hasher.py`)
Every evidence item generated during a scan session is linked into an immutable SHA-256 hash chain:
* `chain_hash[0] = SHA256(content_hash[0] + scan_session_id)`
* `chain_hash[n] = SHA256(content_hash[n] + chain_hash[n-1])`

* **Tamper Evidence:** Modifying, deleting, or reordering any evidence record breaks the chain for all subsequent items.
* **Verification:** `services/evidence/evidence/verification/chain_verifier.py` recalculates the chain against retained root anchors.
* **Trust Boundary:** Tamper-evident chaining protects against post-scan record modification; it does not replace operating system integrity or database access controls.

### 8.3 Durable Crypto Fact Identity (`shared/shared_models/shared_models/asset_identity.py`)
Cryptographic assets across scans and hosts are assigned a durable, deterministic identity key formatted as `fact:v1:<hash>`:
* Raw String = `algorithm` + `` + `purpose` + `` + `locator` + `` + `key_size` + `` + `mode`
* `fact_key = "fact:v1:" + SHA256(Raw String)`

*(Note: `` is the standard ASCII Unit Separator. `None` values are normalized to empty strings. Line numbers are excluded to ensure identity persists across minor code refactorings.)*

---

## 9. Normalization, Deterministic Policy, Drift & Quantum Classification

### 9.1 Normalization Engine (`services/normalization/`)
* **Core Engine:** `services/normalization/normalization/core/engine.py` and `processor.py`.
* **Alias Resolution:** Maps heterogeneous discovery strings to standard IANA/NIST naming:
  * `Rijndael-256` -> `AES-256`
  * `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` -> Protocol: `TLSv1.2`, Key Exchange: `ECDH-RSA`, Cipher: `AES-128-GCM`, MAC: `AEAD`
* **Shared Registry:** Centralized cryptographic taxonomy defined in `shared/shared_models/shared_models/algorithm_registry.py`.

### 9.2 Deterministic Policy Evaluator (`services/policy/`)
* **Evaluator Logic:** `services/policy/policy/core/evaluator.py`.
* **Zero AI / Zero ML:** Policy decisions use deterministic condition trees evaluated against normalized findings.
* **Rule Definitions:** 63 versioned YAML rules organized across 11 packs in `services/policy/rule_definitions/`:
  1. `baseline/`: Fundamental cryptographic hygiene (no hardcoded keys, no DES/3DES, no MD5 for signatures).
  2. `nist/`: NIST SP 800-131A Rev 2, SP 800-52 Rev 2, SP 800-57 key management guidelines.
  3. `pci_dss/`: PCI-DSS v4.0 Requirement 3 (protecting cardholder data) and Requirement 4 (strong cryptography in transit).
  4. `cnsa/`: Commercial National Security Algorithm Suite (CNSA 1.0 and CNSA 2.0 quantum transition mandates).
  5. `fips/`: FIPS 140-2 and FIPS 140-3 approved algorithm enforcement.
  6. `hipaa/`: HIPAA Security Rule technical safeguards for ePHI data encryption.
  7. `key_inventory/`: Key lifecycle, maximum certificate validity periods, and rotation policies.
  8. `regional_bahrain/`: Central Bank of Bahrain (CBB) Cyber Security Guidelines.
  9. `regional_qatar/`: Qatar Central Bank (QCB) Financial Sector Information Security Standards.
  10. `regional_saudi/`: Saudi Central Bank (SAMA) Cyber Security Framework.
  11. `regional_uae/`: UAE National Electronic Security Authority (NESA) IA Standards.
* **Exception Handling:** If a rule evaluation throws an internal processing exception, the evaluator records a `WARN` verdict with full diagnostic context; it **never** silently promotes an error to `PASS`.

### 9.3 Drift & Remediation Verification (`services/drift/`)
* **Verification Engine:** `services/drift/drift/core/verification.py`.
* **States of Administrative vs Physical Reality:**
  * `CONDITION_PRESENT`: The weak cryptographic configuration continues to be actively observed in fresh scans.
  * `VERIFIED`: A fresh authorized scan of the target system has completed with full coverage, and the weak configuration is physically absent.
  * `UNCOVERED`: The target system was scanned, but the specific file, port, or plane could not be inspected due to permissions or scanner errors.
  * `NOT_CHECKABLE`: The asset was decommissioned or the scanner no longer has network access to the target.

### 9.4 Post-Quantum Cryptography (PQC) Classification (`shared_models/quantum_classify.py`)
Classifies cryptographic algorithms and key sizes into four distinct quantum posture tiers:
* **`SHOR_VULNERABLE`:** Public-key primitives susceptible to polynomial-time breakage by Shor's Algorithm on a Cryptanalytically Relevant Quantum Computer (CRQC). Includes RSA, DSA, ECDSA, ECDH, Ed25519, and Classic Diffie-Hellman.
* **`GROVER_MARGINAL`:** Symmetric primitives whose effective security strength is halved by Grover's Algorithm, falling below enterprise security baselines (e.g., AES-128 with effective 64-bit quantum security, 2TDEA, SHA-224, SHA-256).
* **`QUANTUM_RESISTANT`:** Cryptographic algorithms with sufficient quantum security margins:
  * Symmetric ciphers with key size >= 256 bits (e.g., AES-256, ChaCha20-256).
  * Cryptographic hash functions with digest size >= 384 bits (e.g., SHA-384, SHA-512, SHA3-384).
  * Standardized Post-Quantum primitives (FIPS 203 ML-KEM / Kyber, FIPS 204 ML-DSA / Dilithium, FIPS 205 SLH-DSA / SPHINCS+, Stateful Hash-Based LMS/XMSS).
* **`UNKNOWN`:** Unrecognized or custom algorithms whose mathematical parameters cannot be verified against the registry.

---

## 10. The Six BOM Engines, Graph Analytics & What-If Simulation

CryptoScan provides six specialized, interconnected Bill of Materials (BOM) projections derived dynamically from the digital twin and retained evidence:

```
+----------------------------------------------------------------------------------------------------+
|                                THE SIX BILL OF MATERIALS PROJECTIONS                               |
|                                                                                                    |
|  [ CBOM ] ---> Cryptographic Assets (Algorithms, Key Sizes, Modes, Certificates, Protocols)        |
|  [ SBOM ] ---> Software Components (Libraries, Packages, Frameworks, Versions)                    |
|  [ HBOM ] ---> Hardware Roots of Trust (HSMs, TPMs, Smartcards, Server Models)                     |
|  [ NBOM ] ---> Network Topology (TLS Endpoints, Bound Sockets, Cipher Suites, Handshakes)          |
|  [ VBOM ] ---> Vendor Intelligence (Suppliers, EOL Dates, Cryptographic Support Declarations)      |
|  [ TechBOM ]-> Unified Technology Graph (Cross-domain dependency mapping & blast radius)           |
+----------------------------------------------------------------------------------------------------+
```

### 10.1 BOM Projections Overview
1. **CBOM (Cryptographic Bill of Materials):** Comprehensive inventory of all cryptographic assets, keys, certificate chains, and usage contexts. Exportable in **CycloneDX 1.6** specification format (`shared_models/bom_export.py`).
2. **SBOM (Software Bill of Materials):** Inventory of open-source and proprietary software components, runtime dependencies, and cryptographic library linkage.
3. **HBOM (Hardware Bill of Materials):** Physical hardware components, HSM appliances, TPM chips, and cryptographic accelerator cards.
4. **NBOM (Network Bill of Materials):** Active network listeners, bound ports, TLS protocol versions, negotiated cipher suites, and external certificate dependencies.
5. **VBOM (Vendor Bill of Materials):** Third-party commercial vendors, supplier cryptographic capability declarations, and support contract lifecycles.
6. **TechBOM (Unified Technology BOM):** Multi-layered composite graph connecting software, cryptographic primitives, host hardware, and network relationships.

### 10.2 BOM Export Endpoints
* `GET /api/v1/estate/evidence/boms/cbom/export?fmt=cyclonedx` (CycloneDX 1.6 XML/JSON)
* `GET /api/v1/estate/evidence/boms/{kind}/export?fmt=json` (Native detailed JSON)
* `GET /api/v1/estate/evidence/boms/export` (Full 6-BOM zip bundle)
* *Honesty Guard:* If no discovery has occurred for an estate, the export endpoint returns HTTP 404 with `DISCOVERY_NOT_FOUND` rather than an empty document implying zero risk.

### 10.3 Graph Analytics Engine (`services/graph_engine/`)
* **Graph Modeling:** Represents systems, algorithms, certificates, libraries, and network endpoints as attributed nodes and directed relationship edges.
* **Storage Backends:** Dual-mode implementation:
  * In-Memory NetworkX graph engine for standalone/local deployments.
  * Neo4j 5.26 Bolt driver integration for enterprise graph scalability.
* **Cascade & Blast Radius Analysis:** Calculates upstream and downstream impact when a root certificate expires, an algorithm is deprecated, or an HSM partition fails.

### 10.4 What-If Simulation Engine
* Simulates proposed cryptographic migrations (e.g., transitioning all TLS listeners from RSA-2048 to ML-KEM-768 / ECDSA hybrid).
* **Boundaries:** PQC migration wave calculations are fully functional; broader general enterprise failure simulation is classified as `FOUNDATION` maturity. Simulations execute strictly on in-memory graph copies and never modify production configurations.

---

## 11. API Layer, Frontend Console & Real-Time Event Delivery

### 11.1 FastAPI Architecture (`services/api/api/main.py`)
* Assembles ~150 dedicated router modules under `/api/v1`.
* **Middleware Pipeline:**
  1. `RequestIDMiddleware`: Generates and propagates unique W3C trace identifiers (`X-Request-ID`).
  2. `SecurityHeadersMiddleware`: Injects strict CSP, HSTS, X-Frame-Options, and Cache-Control headers.
  3. `TenantResolutionMiddleware`: Extracts tenant ID from JWT claims or API key metadata.
  4. `RateLimitMiddleware`: Enforces token-bucket rate limiting per IP and API key via Redis.
  5. `AuditLoggingMiddleware`: Logs access attempts to immutable audit logs.

### 11.2 Real-Time Event Delivery (`services/eventstream/`, `frontend/src/lib/realtime.tsx`)
* **Server-Sent Events (SSE):** Primary channel for real-time scan progress, change notifications, and system alerts (`GET /api/v1/events/stream`).
* **WebSocket Fallback:** Supported via `services/api/api/routers/ws.py` for bidirectional interactive terminals.
* **Redis Pub/Sub Federation:** Real-time events are published to Redis channel `cryptoscan:events` and fanned out across all active API server instances.

---

## 12. Security Architecture, Process Isolation & Authorization

```
+----------------------------------------------------------------------------------------------------+
|                                    SECURITY & ISOLATION MODEL                                      |
|                                                                                                    |
|  [ Inbound Request ] ---> [ JWT / API Key Auth ] ---> [ RBAC / ABAC Check ]                        |
|                                                              |                                     |
|  [ Database Query ]  <--- [ RLS Tenant Filter ]  <--- [ Tenant Context Isolation ]                 |
|                                                                                                    |
|  [ Worker Parser ]   ---> [ Seccomp Syscall Filter (Denylist) ] ---> [ Socket & Rlimit Guards ]    |
+----------------------------------------------------------------------------------------------------+
```

### 12.1 Authentication & Authorization
* **Authentication:** Multi-mode authentication supporting bcrypt-hashed passwords, TOTP MFA, OAuth2 / OIDC federated SSO, and cryptographically random API keys (`sk_live_...`).
* **RBAC Roles:** Five hierarchical system roles: `SUPER_ADMIN`, `TENANT_ADMIN`, `SECURITY_ANALYST`, `AUDITOR`, `READ_ONLY`.
* **Multi-Tenant Isolation:** Database isolation implemented via PostgreSQL **Row-Level Security (RLS)** using `tenant_id` session variables (`SET LOCAL app.current_tenant = :tenant_id`).

### 12.2 Scanner Sandboxing (`services/scanner/scanner/core/seccomp_guard.py`)
* Installs a Linux seccomp PR_SET_SECCOMP BPF denylist filter for x86_64 and aarch64 architectures on child parser processes.
* Prohibits dangerous syscalls (`ptrace`, `reboot`, `sys_chroot`, `kexec_load`).
* Recursively iterates through file descriptors and closes all non-UNIX socket descriptors before executing untrusted language parsers.
* Enforces strict CPU time and memory virtual address space limits (`rlimit`).
* **Fail-Open Disclosure:** If seccomp cannot be initialized (e.g., non-Linux OS or unprivileged container), the scanner logs an explicit `SECCOMP_UNAVAILABLE` warning on the scan record and continues with standard process isolation.

---

## 13. Database Architecture, ORM Models & Alembic Migrations

* **Engine:** PostgreSQL 15+ in production (SQLite permitted only in zero-worker dev mode).
* **Models:** 108 SQLAlchemy ORM model modules located in `services/database/db/models/`.
* **Repositories:** 55 repository implementations located in `services/database/db/repositories/`.
* **Migration History:** 165 numbered Alembic migrations located in `services/database/migrations/versions/`.
* **Current Schema Head:** `0165_agent_unique_live_name.py` (enforces uniqueness constraints on agent naming per tenant).

### 13.1 Core ORM Data Models Summary
* `ScanSession` (`db/models/scan.py`): Primary record of a source scan execution, status, timing, and gate verdict.
* `System` (`db/models/system.py`): Represents a monitored application, repository, or host estate.
* `CryptoAsset` (`db/models/crypto_asset.py`): Represents a specific cryptographic instance (algorithm, key size, mode).
* `Certificate` (`db/models/certificate.py`): X.509 certificate metadata, issuer chains, SANs, and expiry dates.
* `Finding` (`db/models/finding.py`): Raw finding generated by a scanner parser before normalization.
* `EvidenceItem` (`db/models/evidence.py`): Immutable, canonicalized, hash-chained evidence record.
* `PolicyEvaluation` (`db/models/policy.py`): Stored rule outcomes (`PASS`, `FAIL`, `WARN`) and remediation advice.
* `Agent` (`db/models/agent.py`): Registered Cryptava host agents, public keys, and last heartbeat timestamps.
* `AuditEvent` (`db/models/audit.py`): Immutable administrative audit trail.

---

## 14. Deployment Topologies, Operations & Runbooks

```
+----------------------------------------------------------------------------------------------------+
|                                    DEPLOYMENT TOPOLOGY OPTIONS                                     |
|                                                                                                    |
|  [ Option 1: Dev Local ]   ---> SQLite + API + Vite UI (NO WORKER, queued scans do not run)       |
|  [ Option 2: Local Stack ] ---> Postgres + Redis + API + Worker + UI + MinIO (Full local dev)     |
|  [ Option 3: Dev Compose ] ---> Docker Compose (Postgres, Redis, Neo4j, API, Worker, Daemon)      |
|  [ Option 4: Production ]  ---> HA Postgres (RLS), TLS Redis ACLs, Vault, S3, Isolated Workers    |
|  [ Option 5: Sandbox ]     ---> Meridian Bank 7-Host Simulated Bank Environment                    |
+----------------------------------------------------------------------------------------------------+
```

### 14.1 Deployment Topologies Breakdown
1. **Developer Stack (`scripts/run_dev_stack.sh`):** Smallest footprint. Runs API and Frontend against SQLite. **Has no Redis and no Worker; submitted source scan jobs remain queued.** Ideal for UI and frontend client development.
2. **Local Production-Parity Stack (`scripts/run_local_stack.sh`):** Runs PostgreSQL, Redis, API Server, Worker Pipeline, and Frontend UI. Supports full scan execution and evidence hashing locally.
3. **Docker Compose Stack (`docker-compose.yml`):** Multi-container orchestration binding API to `8010`, PostgreSQL to `55432`, Redis to `56379`, and Neo4j to `57474`. Uses development credentials—**never expose directly to production networks.**
4. **Production Enterprise Stack (`scripts/deploy_prod.sh`):** Requires externally managed high-availability PostgreSQL 15+, TLS-secured Redis with named ACLs, dedicated S3 object storage, and HashiCorp Vault. Enforces database migration preflight checks (`--migrate-only`).
5. **Meridian Bank Sandbox (`sandbox/`):** A pre-configured, 7-host simulated banking estate containing intentionally flawed cryptographic configurations (DES, weak certificates, deprecated SSH ciphers) for training, testing, and demonstration. Seeded via `python scripts/seed_sandbox_bank.py`.

### 14.2 Long-Running Daemons Breakdown
* **Estate Schedule Daemon (`cryptoscan serve` / `cryptoscan serve --once`):** Periodic daemon that leases scheduled estate re-evaluations, computes change feeds, and refreshes BOM projections from **persisted evidence**. It does not perform active network scanning itself.
* **Repository Monitor Daemon (`scripts/run_monitor.py` / `make monitor`):** Continuous monitoring daemon that polls configured Git repositories and directories for file modifications and triggers automated scan jobs.

### 14.3 Operational Runbook & Troubleshooting Matrix

| Symptom | Root Cause | Remediation Action |
|---|---|---|
| Scan job stuck in `QUEUED` state | Worker process is not running, or Redis connection is lost. | Check worker logs; verify Redis connectivity; confirm you are not running the zero-worker SQLite dev stack. |
| Scan immediately marked `REFUSED` | Safe-scan root violation or emergency stop active in control plane. | Verify target directory is in `ALLOWED_SCAN_ROOTS`; check control plane database connectivity and emergency stop table. |
| Scan fails at `stage_evidence` | Permission denied writing ephemeral workspace or invalid JSON serialization. | Ensure worker process has write permissions to temp storage; verify finding size does not exceed 2MB. |
| Host agent reports `SIGNATURE_INVALID` | Enrolled agent public key in PostgreSQL does not match private key at `/etc/cryptava/agent.key`. | Re-enroll agent using a fresh activation token; check if host key was regenerated or rotated. |
| Live estate reports `NO_CHANGE` | Observation graph hash is identical to prior observation. | Normal expected behavior when host configuration has not changed. Check agent heartbeat timestamp to confirm liveness. |
| Policy rule emits `WARN` verdict | Rule threw an unhandled evaluation exception during condition checking. | Inspect rule YAML syntax in `services/policy/rule_definitions/`; check evaluator logs for missing finding attributes. |
| Empty BOM exported (HTTP 404) | No discovery observation has been committed for the requested estate ID. | Run a source scan or submit an agent observation first. CryptoScan refuses to generate empty BOMs that imply zero risk. |

---

## 15. Testing Framework, Quality Assurance & Qualification Status

### 15.1 Testing Framework & Execution Commands
* **Python Backend Test Suite:** `pytest` orchestrated via `Makefile`:
  * `make test`: Runs unit and integration test suite with `pytest-xdist` parallel workers.
  * `make test-serial`: Runs tests sequentially for database migration and concurrency suites.
  * `make test-live`: Runs live integration tests against active local stack.
* **Frontend Test Suite:** Vitest and TypeScript validation:
  * `make test-frontend`: Runs frontend unit and component tests via Vitest.
  * `npm run typecheck` (in `frontend/`): Executes strict TypeScript 5.6 compiler validation.
  * `npm run build`: Tests Vite production bundling and asset tree shaking.
* **All-Inclusive Suite:** `make test-all`: Executes backend, frontend, schema validation, and policy pack tests.

### 15.2 Production Readiness & Qualification Gaps
As documented in `docs/CURRENT-STATE.md` and `docs/CAPABILITY-MATURITY.md`, the following items represent explicit engineering qualification boundaries:
1. **Live Security-Control Drivers:** 9 live drivers are implemented in code; 22 drivers remain fixture-only. Real-device hardware qualification on physical HSMs is pending field site testing.
2. **Disaster Recovery Proof:** PostgreSQL migration and backup scripts are tested; formal Point-in-Time Recovery (PITR) drills on multi-terabyte production datasets require customer site execution.
3. **End-to-End Browser Automation:** Frontend unit tests and build validation are fully operational; full Cypress/Playwright browser automation suites are not bundled in standard CI.

---

## 16. Complete 57-Service Directory & Repository Map

This inventory catalogs all 57 directories present under `services/` in the repository snapshot:

| # | Service Directory | Architectural Domain & Implementation Responsibilities |
|---|---|---|
| 1 | `agent` | File-fed transport agent (`agent/runner.py`) for merging and transmitting pre-generated collector JSON files. |
| 2 | `agility` | Cryptographic agility scoring, calculating algorithm modularity and replacement complexity. |
| 3 | `anomaly` | Statistical and heuristic anomaly detection across cryptographic observation streams. |
| 4 | `api` | Core FastAPI application, ~150 router modules, middleware pipeline, estate twin, and CLI entry points. |
| 5 | `apikeys` | Cryptographic API key generation (`sk_live_...`), bcrypt hashing, tenant scoping, and revocation logic. |
| 6 | `automation` | Playbook engine, webhook dispatchers, and automated ITSM/SIEM incident creation integrations. |
| 7 | `billing` | Tenant subscription tracking, feature tier enforcement, and usage quota metering. |
| 8 | `binary_intelligence` | Static binary analysis engine for ELF, PE, Mach-O, and JAR files to detect embedded crypto constants. |
| 9 | `business_context` | Business application mapping, asset criticality weighting, and data classification tagging. |
| 10 | `cbom` | Cryptographic Bill of Materials (CBOM) generation, CycloneDX 1.6 serialization, and digital twin projection. |
| 11 | `cloud_scanner` | Read-only cloud infrastructure collector querying AWS KMS, Azure Key Vault, and GCP Cloud KMS. |
| 12 | `compliance` | Regulatory mapping engine translating findings into compliance matrices for PCI-DSS, NIST, SAMA, etc. |
| 13 | `connector_sdk` | Standardized plugin SDK for building third-party discovery, SIEM, and ticketing connectors. |
| 14 | `container_scanner` | Container image layer unpacker and static package/binary inspector for Docker/OCI images. |
| 15 | `control_plane` | Centralized admission control, target root enforcement, safe-scan leases, and emergency stops. |
| 16 | `correlation` | Multi-source evidence and asset identity correlation engine (`fact:v1:` resolution). |
| 17 | `cryptava` | Dedicated Linux host collection agent implementing the 6 observation planes and Ed25519 signing. |
| 18 | `cryptolog` | Immutable cryptographic event ledger and forensic transaction logger. |
| 19 | `dashboard` | *Legacy empty placeholder directory; all modern UI code is located in `frontend/`.* |
| 20 | `database` | 108 SQLAlchemy ORM models, 55 repositories, 165 Alembic migrations, and RLS tenancy managers. |
| 21 | `datalake` | S3/Parquet data lake export adapters for enterprise big-data and analytics pipelines. |
| 22 | `deduplication` | Hash-based finding and evidence deduplication engine across concurrent scan jobs. |
| 23 | `devsecops` | Software supply chain security integration, CI gating (`ci_gate.py`), and PR comment generators. |
| 24 | `drift` | Baseline comparison engine and physical condition verification (`VERIFIED` vs `CONDITION_PRESENT`). |
| 25 | `eventstream` | Server-Sent Events (SSE) and Redis Pub/Sub event streaming infrastructure. |
| 26 | `evidence` | Canonical JSON serialization, SHA-256 evidence hash chaining, manifest packaging, and standalone verification. |
| 27 | `governance` | Cryptographic policy approval workflows, exception management, and risk acceptance tracking. |
| 28 | `graph_engine` | Attributed graph engine (NetworkX in-memory / Neo4j Bolt) for dependency and blast radius analysis. |
| 29 | `identity` | User authentication, TOTP MFA, OIDC/SAML/LDAP federated SSO, and RBAC permission enforcement. |
| 30 | `inventory` | Unified asset inventory service managing System, CryptoAsset, and Certificate lifecycle records. |
| 31 | `keyassure` | Cryptographic key assurance validation (entropy checks, public exponent validation, key length rules). |
| 32 | `marketplace` | Extensible plugin catalog and rule pack distribution marketplace infrastructure. |
| 33 | `network_scanner` | Active TLS prober, cipher suite enumerator, and X.509 certificate chain validator. |
| 34 | `normalization` | Canonical algorithm normalization, alias mapping, and registry lookup engine. |
| 35 | `observability` | Prometheus metrics exporters, OpenTelemetry distributed tracing, and health check endpoints. |
| 36 | `os_intelligence` | Linux kernel cryptographic subsystem inspector (`/proc/crypto`, AF_ALG, cryptographic modules). |
| 37 | `ot_safety` | Operational Technology (OT) safe-scan guardrails preventing active probing of fragile SCADA/PLC links. |
| 38 | `ot_scanner` | Passive/authorized discovery collector for industrial automation and SCADA network protocols. |
| 39 | `payment_crypto` | Specialized payment card industry cryptography inspector (PIN blocks, DUKPT, EMV, HSM commands). |
| 40 | `performance` | Benchmarking harnesses, load generation tools, and latency profiling collectors. |
| 41 | `policy` | Deterministic YAML policy engine, condition evaluators, and 63 versioned rule definitions. |
| 42 | `privacy` | Cryptographic privacy assessment (differential privacy metadata, zero-knowledge proofs, homomorphic encryption). |
| 43 | `quantum` | Shor/Grover quantum risk classification, PQC readiness scoring, and algorithm migration planning. |
| 44 | `remediation` | Remediation task management, ticket tracking, automated guidance, and SLA tracking. |
| 45 | `reporting` | PDF, CSV, and HTML compliance and executive summary report generation engine. |
| 46 | `ruleset` | Custom ruleset authoring, validation, and version control managers. |
| 47 | `runtime` | Dynamic runtime process inspection and eBPF cryptographic hook integration adapters. |
| 48 | `scanner` | Multi-language static source scanner, AST parsers, regex extractors, and seccomp sandbox guards. |
| 49 | `sector_profiles` | Industry-specific policy profiles (Banking, Healthcare, Defense, Telecommunications, Cloud Provider). |
| 50 | `sla` | Remediation SLA policy definition, escalation workflows, and overdue finding calculators. |
| 51 | `telecom_scanner` | Specialized 3GPP and telecom cryptographic protocol discovery (A5/1-3, Milenage, TUAK, IPsec). |
| 52 | `universal_crypto` | Unified abstraction layer over heterogeneous software, hardware, and cloud cryptographic providers. |
| 53 | `universal_platform` | Cross-platform OS abstraction layer for Windows, Linux, and macOS host metadata collection. |
| 54 | `universal_vendor` | Vendor catalog, capability matrices, and declared cryptographic compliance profiles. |
| 55 | `vaultlease` | Dynamic credential and certificate lease manager for HashiCorp Vault integrations. |
| 56 | `vendor_intel` | Vendor security advisory tracker and cryptographic vulnerability intelligence feed. |
| 57 | `worker` | Redis job queue consumer, process pool manager, execution gatekeeper, and 12-stage scan pipeline runner. |

---

## 17. Exhaustive 99-Surface Console Navigation & Feature Reference

The CryptoScan single-page application (`frontend/`) contains exactly 99 classified functional surfaces organized into five top-level navigation groups (**Overview, Discovery, Intelligence, Governance, Administration**) and core Authentication flows:

| Route | Area | What it is, and its stated limit |
|---|---|---|
| `/admin` | Administration | Admin user management and audit trail. |
| `/automation` | Administration | Playbooks + ITSM/SIEM delivery; 2.3k LOC, 6 test files. |
| `/identity` | Administration | Users, roles, MFA, OIDC/SAML/LDAP, API keys, lockout, audit chain. |
| `/integrations` | Administration | GitHub webhooks, CI gate, SMTP, ITSM/SIEM connectors (burn-in covers them). |
| `/notifications` | Administration | In-app notifications + SMTP; channels beyond email are connectors. |
| `/onboarding` | Administration | Org/connector onboarding flow for SaaS mode. |
| `/organization` | Administration | Org structure + business context seed. |
| `/platform-p2` | Administration | Phase-2 platform features behind one page (marketplace, datalake, anomaly) — each < 700 LOC. |
| `/resilience` | Administration | Backup/DR/air-gap status; scripts are tested, the page is new. |
| `/scope` | Administration | Platform scope self-description (platform_scope.py) — what we do and refuse to do. |
| `/security` | Administration | Security settings surface; overlaps security-center. |
| `/security-center` | Administration | Security posture of the platform itself (headers, rate limits, audit chain verify). |
| `/settings` | Administration | App settings + org profile persisted in app_settings. |
| `/state-machines` | Administration | The canonical State Machine Register on screen: every state the product can be in, observed from code and never invented. Semantic state classes carry one tone each so a state looks the same on every page; transitions are the moves code actually makes; the honesty invariants (unknown is never zero, a failed read never prints zeros, absence is never a clean result, capability is never usage, a refusal is counted never drawn as a truth) travel with the machines they govern. Machines whose vocabulary is not yet observed are listed as such instead of guessed. The register is machine-readable (shared_models state-machines module and the console's library copy, pinned byte-identical by tests), so agents, backend code and the console read one vocabulary. |
| `/system-health` | Administration | /health, /readyz, /metrics, DB health. |
| `/tenancy` | Administration | Multi-tenant core landed in migration 0057; artifact tenancy sealed at rest; single-tenant is GA. |
| `/invite-accept` | Auth | Tenant invitations belong to the SaaS mode (beta). |
| `/login` | Auth | Password + MFA + SSO login. |
| `/register` | Auth | Self-service signup is for the multi-tenant SaaS mode (migration 0057), which is beta. |
| `/reset-password` | Auth | Token-based reset with SMTP delivery. |
| `/assets` | Discovery | Unified asset inventory (System/CryptoAsset/Certificate) backed by Alembic-managed tables. |
| `/catalog` | Discovery | Hardware/vendor catalog browse. |
| `/certificates` | Discovery | Certificate inventory + expiry from network and source scans. |
| `/cloud` | Discovery | Read-only AWS/Azure/GCP estate scan; 15k LOC, 25 test files. Needs credentials to show data. |
| `/cmdb` | Discovery | CMDB import/resolution; ServiceNow mapping is field-tested with one schema. |
| `/collector-depth` | Discovery | Four measured matrices compiled from the collectors present in this build: runtime observation depth per family (one family reaches call-level; installed is never reported as executed), network protocol readers per protocol (TLS/database handshakes, SSH/IPsec offers, and the protocols with no reader at all listed as absent), Windows layer-by-layer reach with the server's own NO on whether it is a complete Windows collector, and the depth of each of the six BOM projections on the stored snapshot. A fifth tab prints the maturity register: eight areas and ~46 surfaces, each carrying a readiness (OPERATIONAL, CANDIDATE or FOUNDATION) beside its coverage state, the collector behind it, the work still missing and the route that proves it, plus the claims the product may and may not make and the five capabilities it does not present as operational. A sixth tab prints the simulation boundary: the ten enterprise scenarios an engine is asked for, with EXISTS/PARTIAL/ABSENT, the scenario ids that implement each row, and what each cannot compute. Every number is echoed from the API; no percentage or score is computed anywhere. |
| `/cryptava` | Discovery | Fleet of Cryptava host agents: one per Linux server, each enrolled under a unique name with its own signing key. Shows who is online (heartbeat within three minutes), each agent's last signed report per BOM (complete, partial or failed, with the reason) and whether the signature verified. Windows hosts, vendor contracts and automatic agent upgrades are not covered. |
| `/dev-sec-ops` | Discovery | SBOM/container/binary/firmware/mobile/WASM scanning, VEX, licence, gates and correlated binary BOM sidecars; bounded evidence and explicit refusal/partial states. |
| `/hardware` | Discovery | HSM/TPM/firmware plugins exist (ADR-014); live hardware collection needs vendor access and has a short field history. |
| `/live-environment` | Discovery | Live environment roll-up of runtime + network. |
| `/live-scanners` | Discovery | Cryptava agent fleet from /operations/fleet: heartbeat liveness, delivery, and every collector plane and source per agent; server-side scanners embedded. |
| `/network` | Discovery | TLS/cipher/cert probes; 15k LOC, 33 test files. |
| `/runtime` | Discovery | Per-host services, listeners, loaded crypto libraries (runtime edges), certificates, keys, algorithms and signed load samples from /operations/hosts; agent rollout is per-deployment. |
| `/scanners` | Discovery | Source/network/cloud/container/OT scan triggers over the worker pipeline (12 stages, 29 test files). |
| `/telecom` | Discovery | 5G NF TLS/cert posture; 1.5k LOC with 24 tests; ran against lab targets only. |
| `/vendor` | Discovery | 68 vendor plugins across 16 categories; 14k LOC, 31 test files. |
| `/vendor-due-diligence` | Discovery | Strict versioned supplier profiles and provenance metadata are implemented; approval completeness and external vendor validation still require customer qualification. |
| `/assurance-coverage` | Governance | A source register can be declared and read, but observation and revision writes still lack a console workflow; registration is not coverage. |
| `/assurance-qualification` | Governance | Read-only qualification views exist; supplier and adapter approval writes require separate operator workflows. |
| `/assurance-records` | Governance | Reads immutable assurance revisions, but does not originate or independently approve them. |
| `/assurance-sampling` | Governance | Shows frozen predictions without a score; domain-owner sampling review is not submitted from this page. |
| `/assurance-trace` | Governance | Displays retained relationship evidence and unresolved links, not a verified runtime call graph. |
| `/audit` | Governance | Who did what, when: the hash-chained audit trail with its chain verdict, filterable by actor and action. |
| `/banking-regulatory` | Governance | Banking/SWIFT CSP mapping over the policy engine; regulator-specific packs still growing. |
| `/compliance` | Governance | Requirement-by-requirement reports from policy evidence, 6 templates. |
| `/crypto-assurance` | Governance | KeyAssure checks; 1.7k LOC but a single test module. |
| `/evidence` | Governance | SHA-256 content/chain/manifest hashes, audit packs, verify endpoint. |
| `/governance` | Governance | Access reviews, exceptions, sign-off; 1.9k LOC, 4 test files. |
| `/sectors` | Governance | Sector profiles (bank/telecom/energy) select policy packs; 900 LOC. |
| `/security-controls` | Governance | Read-only inventory of the bank's own controls (firewall/IDS/WAF/HSM/KMS/PKI, 13 types): it records what each control enforces and exports findings; it is not a firewall, an IPS or a rate limiter, and a spec that would mutate a control is refused at registration. |
| `/security-policy` | Governance | YAML policy packs (BASELINE/PCI/NIST 131A/CNSA 2.0/FIPS/HIPAA), 82 tests, no AI. |
| `/supervision` | Governance | Supervisory-review view for regulators; a read model over evidence, early. |
| `/trust` | Governance | Trust-score surface; scoring inputs still being defined. |
| `/agility` | Intelligence | Crypto-agility scoring; 900 LOC, 37 tests; scoring model still being calibrated. |
| `/binary-intelligence` | Intelligence | Binary Intelligence (docs/binary-intelligence/01_PRODUCT_SPEC.md): evidence-backed cryptographic discovery from compiled artifacts — format identity from content, immutable SHA-256 identity, bounded parsers that fail safe, capability-versus-usage classification, confidence separate from coverage, provides/uses relationships with provenance, private-key contents never as findings, and static analysis that never executes the artifact. Deep reverse-engineering, dynamic analysis and universal firmware support remain external capabilities. |
| `/cbom` | Intelligence | Shared Technology BOM (SBOM/CBOM/HBOM/VBOM), snapshots and signed exports; system CBOMs carry real estate dependency edges (SystemAsset + SystemDependency, both directions) and scan CBOMs carry the scanner's observed cascade (providers, waves); the unified cross-BOM cascade answers 'what breaks if X changes' across code, network, system graph, process, hardware, vendor and library layers over the digital-twin snapshot, with persisted run history, run-to-run diffs across every layer, migration-wave grouping, point-in-time replay over captured twin snapshots, and watched targets that alert when the blast radius changes; the Dependency Graph page manages edges and runs cascades in the UI; binary scans additionally expose static NBOM and vulnerability sidecars through Applications. |
| `/crypto` | Intelligence | Algorithm registry + normalized crypto view (114 normalization tests). |
| `/crypto-assets` | Intelligence | Crypto inventory from the normalized findings table. |
| `/crypto-changes` | Intelligence | Change timeline from drift + scan history. |
| `/cryptolog` | Intelligence | Cryptographic event intelligence: recorded events with evidence and provenance, idempotent ingestion, corrections that never rewrite the original, and deterministic rules CL-001..CL-015 that open investigations rather than declare verdicts. Signed ledger checkpoints require the deployment's protected signer and retention store. |
| `/dependency-graph` | Intelligence | Same graph engine as /graph. |
| `/digital-twin` | Intelligence | Estate replica with measured fidelity, evidence reconciliation and ten deterministic scenario types, fed by live state, wire scans, the dependency graph and the hardware fleet; scenario models are heuristic projections, not vendor simulations. Simulation is scenario-specific: the PQC migration foundation is real, the generic enterprise engine is not implemented, and the scenario-models read states which of the ten scenarios compute and what each cannot see. |
| `/drift` | Intelligence | Baseline approval + drift events + CI gate; 15 test files. |
| `/estate-twin` | Intelligence | Walks the twin's own chain over one stored snapshot: estate, assets, relationships, crypto graph, evidence graph, history, impact and simulation. Each link reports POPULATED, EMPTY, NOT_EVALUATED or AWAITING_INPUT as the server measured it, and a link the server could not read is never drawn as empty; it needs a stored discovery run and computes no score of its own. |
| `/findings` | Intelligence | Policy-evaluated findings with evidence links. |
| `/graph` | Intelligence | Neo4j dependency graph is optional at runtime (in-process engine is the fallback and the tenant-isolated path); 3.2k+ LOC. Edge management API with provenance (source/created_by/confidence/last_verified), discovered-edge adoption (scanner cascade + graph snapshots → operator approval), declared crypto↔hardware and vendor-of-vendor linkage, and asset-level blast radius (shared asset → union over every using system) are live with tenant-scoped tests; scale evidence on real Neo4j estates is still open. |
| `/hbom` | Intelligence | Hardware BOM view over the Technology BOM; depends on hardware scan coverage. |
| `/intelligence` | Intelligence | The roadmap workbench over live estate rows: evidence-linked threat findings (a detector with no evidence source is listed as not-fired with its reason — an explained absence, never an all-clear), five separate risk dimensions (the quantum threat horizon is a required policy input, unknown dimensions are UNKNOWN rather than zero, and blending is opt-in and shows its arithmetic), PQC migration-stage claims (support-derived claims stay SUPPORT_ONLY: a library supporting ML-KEM is not readiness), and snapshot simulations (labelled hypothetical, proven and assumed dependencies kept apart). Collection coverage is modelled and tested but has no live endpoint yet, and the page says so instead of inventing coverage. |
| `/libraries` | Intelligence | Library fingerprint database (ADR-007). |
| `/live-asset-intelligence` | Intelligence | The unified BOM console: materialise → version → compare → export. |
| `/migration` | Intelligence | Post-quantum migration plan read from the agents' estate graph: systems holding broken, deprecated, quantum-vulnerable or short-key crypto in dependency-ordered waves (a provider moves before its callers, mutual callers together), what moves to what per system, and estate-wide workstreams linked to the Simulation and to task planning; a plan only, nothing is re-keyed, and a system with nothing observed is not stated as safe. |
| `/nbom` | Intelligence | Network BOM from authorized network evidence plus static binary capability candidates. Binary-derived records are marked `observed: false` and do not prove a live listener; corroboration requires a separately authorized network probe. |
| `/os-kernel-intelligence` | Intelligence | OS & Kernel Intelligence (docs/os-kernel-intelligence/01_PRODUCT_SPEC.md): read-only Linux OS and kernel cryptographic inventory — OS/kernel identity, Kernel Crypto API registrations with the generic algorithm name distinct from the implementation driver, module inventory with fail-safe row validation, kernel configuration states where an explicit 'not set' is distinct from a missing source, disk-encryption metadata (never key files), hardware trust metadata and collection coverage that records unavailable sources with their reasons. runtime_usage_confirmed stays false: a registered implementation is never proof of runtime use. The OS-CRYPTO-001..018 catalogue evaluates as detections, never verdicts, with severity computed by the versioned R=f(S,E,X,B,C) ladder whose factors are preserved. Tier-2 runtime monitoring (eBPF), Windows/macOS adapters, Secure Boot/certificate/TLS-collection sources and SBOM/BOM integration are NOT IMPLEMENTED and reported as not-evaluable, never as clean; one host is never enterprise qualification. |
| `/performance` | Intelligence | ZELNX Performance Intelligence (docs/performance/01_PRODUCT_SPEC.md): tenant-scoped, time-bounded metric views with missing telemetry named unknown — never zero; bandwidth capacity never shown as throughput; alerts that state proven AND not-proven with computed severity; forecasts labelled forecast, not fact; controlled benchmarks never presented as production performance; investigations that end at correlation, never causation. Real bank collection overhead measurement and HSM/KMS/PQC benchmarks remain external acts. |
| `/pqc` | Intelligence | Quantum classification lives in shared_models (176 tests) and runs as a pipeline stage. |
| `/pqc-map` | Intelligence | Geographic/estate PQC map; needs location context the scanners do not collect yet. |
| `/priorities` | Intelligence | Every crypto weakness the agents observed (broken or deprecated algorithms, short RSA keys, expiring certificates, old TLS and weak suites, hard-coded keys, Shor-vulnerable algorithms, libraries without ML-KEM/ML-DSA, HSMs outside FIPS mode, vendors without a declared post-quantum release or support contract), ranked deterministically by severity × system criticality with the formula shown; vendor readiness is declared, not observed, and unrecorded capabilities are listed as unknowns. |
| `/protocols` | Intelligence | Protocol posture view from network scans. |
| `/remediation` | Intelligence | Owned task lifecycle: tasks opened from estate weaknesses or from the issues of a simulated migration (ids re-checked on the server, no duplicates), verified against the agents' next report (finding gone with the asset still observed: verified; still there: failed; no newer report or asset vanished: inconclusive) or against rescan evidence for scan tasks. |
| `/risk` | Intelligence | Risk roll-up; weights documented but not yet regulator-validated. |
| `/sbom` | Intelligence | A versioned software projection over available evidence; deployments and missing component versions remain unproven. |
| `/security-intelligence` | Intelligence | Cross-scanner identity resolution + profiles; roadmap in SECURITY-INTELLIGENCE-ROADMAP.md. |
| `/simulation` | Intelligence | Migration simulation over the Digital Twin read through its six BOMs: every CBOM, NBOM, SBOM, HBOM, VBOM and technology-BOM component with the business systems it belongs to through evidenced edges, and for one algorithm change a status per component (affected, at risk, unknown, ready, not affected) with its cause and action, the migration problems filed under the BOM layer they come from, and for each system-to-system connection which side changes, what happens to the other side, the components both share and how far the change ripples; read-only, vendor capabilities are declared not observed and an unknown capability stays unknown. Folded under Advanced: a what-if workspace over the estate twin with two families and thirteen question kinds: seven built-in scenarios that edit an evidence fact on a copy (replace, retire, disable a protocol, upgrade, remove a component, resize a key, replace everything Shor-vulnerable), a custom scenario authored as a bounded expression, a COMPOSITE sequence of up to five of those applied in order to one copy (a step may name a stored twin snapshot with as_of, so a plan written against Q2 evidence is judged on Q2's evidence while its change lands on today's estate — a record that has since left the estate is counted, never resurrected, and a date is refused because a date is not evidence), and four cascades that walk a failure outward from seeds (asset unavailable, crypto compromise, algorithm breaks everywhere, a CA or PKI issuer compromised), each previewed before it runs so nothing is read as a finding before it is known to reach something, each re-projecting or explicitly not re-projecting the six BOMs, each reporting the live projection id unchanged, and each stored quarantined against the evidence state it was computed from; scenarios change evidence facts and cascades travel established edges only — neither models configuration, traffic, redundancy, approvals or a deployment plan. This is not a generic enterprise simulation engine: nine of the ten registered scenarios model only part of the mechanism and each says which part it cannot see. |
| `/twin-walkthrough` | Intelligence | The specification's thirteen investigations on one canvas: pick an asset, then step through coverage, identity, relationships, crypto facts, network, hardware/HSM, vendors, evidence records, observation dates, drift, blast radius, the facts a scenario would read and PQC exposure. Every step reads the twin the full screen reads, a failed read is printed as a failed read rather than a zero, and nothing is written or simulated from the canvas. The network step also carries the protocol floor: pick SSLv3 through TLSv1.3 and it reports which observed handshakes negotiated below it, which protocol values this build cannot rank and which assets carry no handshake evidence — the last two published as findings, never as compliance — beside a separate DECLARED axis (what TLS configuration files allow, read from stored host snapshot imports by the HOST plane): which configurations still permit a protocol below the floor, which top out below it and the edges that would strand (an empty edge list reads “nothing recorded on either side of it”, not “nothing would break”), which declare a version this build cannot rank, and which were only partly parsed. The network step also carries the client-offer axis: what connecting clients actually offered on the wire at an approved probe (a client offering below the floor would negotiate below it if offered — runtime acceptance, stronger than a declaration, never counted as a negotiation), which clients the estate knows exist but has never seen offer anything (listed as unseen, never as compliant), and a record that states two negotiated versions is published as a contradiction with neither ranked. What it cannot see is now the residue: clients that never connect to the approved probe. The PQC step also carries the declared population: the bank supplies its own counts per asset class and the estate is measured against them, so a class with no declared count prints no percentage at all, finding more than was declared is a disagreement rather than coverage above 100%, and a declared class the estate cannot see is a collection gap rather than an empty estate; beside it the six claim types (asset presence, relationship, algorithm use, key size, certificate, ownership) are measured separately, with a claim the estate does not hold reported as missing from the estate rather than proven absent, and precision explicitly not reported. |
| `/vbom` | Intelligence | A supplier projection from retained evidence and declarations, not independent supplier validation. |
| `/what-if` | Intelligence | One-screen go / no-go for any crypto change, read from the live estate graph with the same engine as the Simulation page: a verdict (blocked, parallel run, direct cut-over, or nothing to migrate), seven feasibility checks condensed from the per-component BOM statuses (crypto in use, certificates and CAs, crypto libraries, HSMs and key stores, declared vendors, network endpoints, connected systems) and the phased plan; a check with nothing recorded is unknown, vendor readiness is declared not observed, and nothing is changed. |
| `/reports` | Output | JSON/HTML/PDF reports and schedules over the evidence chain. |
| `/accuracy` | Overview | Detector precision/recall panel; needs labelled ground truth per estate. |
| `/alerts` | Overview | Alert stage output + monitor events. |
| `/command-center` | Overview | Reads the live stats/summary endpoints; empty until a scan runs. |
| `/executive` | Overview | Executive summary over the same stats; presentation layer. |
| `/launch-readiness` | Overview | Gated independent-report, operational-duty and bounded-pilot records; real assessor execution, site exercises and customer acceptance require external evidence. |
| `/live` | Overview | Business systems from /operations/{monitor,fleet,hosts}: hosts per declared system with liveness, load, collector completeness and quantum-vulnerable uses. Connection age is always stated, because a quiet estate and a stopped agent look identical; a pattern is never raised to an incident by the platform. |
| `/live-monitor` | Overview | Status and deterministic alerts from /operations/monitor over agent heartbeats, delivery, collector planes, performance samples and the change feed; a quiet monitor is not proof the estate is safe. |
| `/live-stream` | Overview | Activity timeline from /operations/activity: estate changes, threat patterns, agent lifecycle and remediation actions attributed to agents and systems; SSE event bus embedded. |
| `/operator-decisions` | Overview | Exact-estate decision and condition-proof workflow; local workloads tested, site capacity and deployment acceptance remain open. |
| `/role-dashboard` | Overview | Per-role landing view. |
| `/search-results` | Overview | Cross-inventory search. |
| `/timeline` | Overview | Estate timeline; aggregates several beta sources. |

---

## 18. Code-Reading Routes, Tracing & Debugging Guide

### 18.1 Tracing Common Code Execution Pathways

#### Pathway 1: Tracing a Source Code Scan Request
1. **Frontend Trigger:** User clicks "Start Scan" in `frontend/src/pages/Scans.tsx` -> calls `api.post('/api/v1/scans', payload)` in `frontend/src/lib/api.ts`.
2. **API Admission:** Handled by `services/api/api/routers/scans.py` -> validates target path against `ALLOWED_SCAN_ROOTS` -> enqueues job ID on Redis list `cryptoscan:jobs`.
3. **Worker Pickup:** `JobConsumer.run()` in `services/worker/worker/core/job_consumer.py` pops job -> invokes `ExecutionGate.verify()` in `execution_gate.py` -> dispatches `PipelineRunner.run()`.
4. **Pipeline Execution:** `PipelineRunner` in `services/worker/worker/pipeline/pipeline_runner.py` executes stages 1 through 12 sequentially.
5. **Scanner Parsing:** Stage 3 dispatches `services/scanner/scanner/core/engine.py` -> executes language-specific parser under `scanner/parsers/`.
6. **Evidence Hashing:** Stage 4 invokes `services/evidence/evidence/hashing/canonical_serializer.py` and `chain_hasher.py`.
7. **Database Commit:** Stage 5 opens an owned transaction in `services/database/db/repositories/scan_repository.py` and commits scan records.
8. **UI Notification:** Stage 12 publishes an event to Redis pub/sub -> API SSE gateway in `services/api/api/routers/events.py` streams update to `frontend/src/lib/realtime.tsx` -> UI updates in real time.

#### Pathway 2: Tracing Live Agent Host Ingestion
1. **Agent Collection:** `Cryptava.collect()` in `services/cryptava/cryptava/agent.py` iterates over collectors in `cryptava/collectors/` -> builds 6-plane observation payload.
2. **Local Signing:** Cryptava signs payload bytes using its local private key `/etc/cryptava/agent.key` via Ed25519.
3. **HTTP Upload:** Agent calls `POST /api/v1/ingestion/observations`.
4. **API Ingestion:** Router `services/api/api/routers/ingestion.py` verifies Ed25519 signature against registered agent public key -> computes server-side graph hash.
5. **Change Evaluation:** If hash matches prior state, returns `NO_CHANGE` (stored: false) and updates heartbeat. If hash differs, passes payload to `services/api/api/estate_discovery.py`.
6. **Twin Update:** Estate twin updates contributor slice, appends discrete delta events to `estate_change_feed.py`, and refreshes dynamic BOM models.
7. **UI Update:** Live estate console in `frontend/src/pages/LiveEstate.tsx` reflects fresh inventory without requiring a manual rescan.

---

## 19. Technical Glossary & State Machine Registry Reference

### 19.1 Technical Glossary
* **CBOM (Cryptographic Bill of Materials):** A structured, machine-readable inventory of cryptographic assets, algorithms, keys, certificates, and protocols, standardized in CycloneDX 1.6 format.
* **Canonical Serialization:** A deterministic JSON encoding process that strips volatile identifiers (`evidence_id`, timestamps) and sorts dictionary keys lexicographically to ensure repeatable cryptographic hashing.
* **Digital Twin:** A bounded, evidence-grounded virtual model of an authorized enterprise's live cryptographic posture, updated dynamically via signed agent observations and scans.
* **Drift:** The measured divergence between a system's historical cryptographic baseline and its current observed state.
* **Ed25519:** A high-speed, elliptic-curve digital signature scheme (Curve25519) utilized by Cryptava agents and the API to guarantee observation authenticity and non-repudiation.
* **Grover's Algorithm:** A quantum computing algorithm that provides a quadratic speedup for unstructured search, effectively halving the symmetric security strength of block ciphers and hash functions (e.g., AES-128 provides 64-bit quantum security).
* **HBOM / NBOM / SBOM / VBOM / TechBOM:** Hardware, Network, Software, Vendor, and Unified Technology Bills of Materials.
* **PQC (Post-Quantum Cryptography):** Cryptographic algorithms (such as ML-KEM, ML-DSA, SLH-DSA) mathematically structured to withstand attacks by both classical and cryptanalytically relevant quantum computers.
* **Row-Level Security (RLS):** A PostgreSQL security feature that restricts database rows accessible to a query based on the executing user's tenant context.
* **Seccomp (Secure Computing Mode):** A Linux kernel feature used by CryptoScan to restrict the system calls permissible by untrusted scanner child processes.
* **Shor's Algorithm:** A quantum algorithm that solves integer factorization and discrete logarithms in polynomial time, rendering all classical public-key cryptography (RSA, DSA, ECDSA, Diffie-Hellman) completely insecure.

### 19.2 Canonical State Machine Registry Reference
As codified across the repository and console (`/state-machines`), CryptoScan's core operational entities transition through strict, finite state sequences:

1. **Scan Session Lifecycle:**
   `PENDING` -> `QUEUED` -> `RUNNING` -> [`COMPLETED_PASSED` | `COMPLETED_FAILED` | `REFUSED` | `FAILED`]
2. **Drift & Finding Verification Lifecycle:**
   `OPEN` -> `ACKNOWLEDGED` -> `IN_REMEDIATION` -> `ADMIN_RESOLVED` -> [`VERIFIED` (fresh scan proves absence) | `CONDITION_PRESENT` (finding still observed)]
3. **Agent Connectivity Lifecycle:**
   `REGISTERED` -> `ACTIVATED` -> [`LIVE` (heartbeat < 5m) | `STALE` (heartbeat > 5m) | `NEVER_CONNECTED`]
4. **Threat Pattern Severity Classes:**
   `LEVEL_0` (Routine) -> `LEVEL_1` (Unexpected) -> `LEVEL_2` (Suspicious) -> `LEVEL_3` (Human Assigned) -> `LEVEL_4` (Multi-Pattern)

---

**End of Handbook.**  
*For live capability status and schema revisions, refer to `docs/CURRENT-STATE.md` and `docs/CAPABILITY-MATURITY.md`.*
