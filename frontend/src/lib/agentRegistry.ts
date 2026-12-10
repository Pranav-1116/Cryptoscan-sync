/**
 * Meridian Bank - 7 Cryptava Agent Fleet Registry.
 *
 * Provides authoritative mapping between the 7 synthetic bank hosts / containers
 * and their respective discovered components across all 6 BOM planes:
 * - HBOM: Hardware components, CPU features, disk devices, NICs, PCI, TPM/HSM.
 * - SBOM: OS package databases, runtimes, versions, libraries.
 * - CBOM: Cryptographic algorithms, certificates, keys, ciphers, and protocols.
 * - NBOM: Network listeners, interfaces, ports, and TLS configurations.
 * - VBOM: Hardware/software vendors, suppliers, and support contracts.
 * - TechBOM: Full architectural topology, layers, and service dependencies.
 */

export interface AgentDefinition {
  id: string;
  name: string;
  system: string;
  systemLabel: string;
  ip: string;
  platform: string;
  role: string;
  tone: string;
  hbom: {
    componentsCount: number;
    platformType: string;
    model: string;
    cpu: string;
    storage: string;
    securityModules: string;
    contracts: string;
  };
  sbom: {
    packagesCount: number;
    os: string;
    runtime: string;
    keyPackages: string[];
  };
  cbom: {
    algorithms: string[];
    protocols: string[];
    certificates: string[];
    keys: string[];
  };
  nbom: {
    listeners: string[];
    ports: number[];
  };
  vbom: {
    vendors: string[];
    contracts: string[];
  };
}

export const BANK_AGENTS: AgentDefinition[] = [
  {
    id: "agent-mobileapi01",
    name: "mrdn-sbx-dc1-mobileapi01",
    system: "mobile-api",
    systemLabel: "Mobile Banking API Gateway",
    ip: "10.210.0.3",
    platform: "Alpine Linux 3.20 (VMware VM)",
    role: "Mobile API Gateway · iOS & Android token validation",
    tone: "cyan",
    hbom: {
      componentsCount: 10,
      platformType: "Virtual Machine (VMware 7,1)",
      model: "VMware Virtual Platform",
      cpu: "Intel(R) Xeon(R) Gold 6338 (8 cores, AES-NI, SHA-NI, PCLMULQDQ)",
      storage: "4 virtual SCSI block devices / dev mapper",
      securityModules: "No TPM · Software Key Store",
      contracts: "VMware ProSupport, Dell PowerEdge R760 Cluster",
    },
    sbom: {
      packagesCount: 18,
      os: "Alpine Linux v3.20.3 (Kernel 6.6.58-0-lts)",
      runtime: "Go 1.22 / Gin Web Framework",
      keyPackages: ["libsodium 1.0.18", "openssl 3.3.2-r0", "nginx 1.26", "ca-certificates 20240203"],
    },
    cbom: {
      algorithms: ["ECDSA (P-256)", "Ed25519", "X25519", "AES-256-GCM", "SHA-256", "HMAC-SHA256"],
      protocols: ["TLS 1.3", "TLS 1.2", "HTTPS (mTLS)"],
      certificates: ["mobile-api.bank.sandbox (ECDSA P-256 / Meridian Issuing CA)"],
      keys: ["Device binding Ed25519 tokens", "JWT ES256 signing keys", "TLS session tickets"],
    },
    nbom: {
      listeners: ["0.0.0.0:443 (HTTPS mTLS API)", "0.0.0.0:22 (SSH)"],
      ports: [443, 22],
    },
    vbom: {
      vendors: ["Broadcom / VMware", "Dell Technologies", "OpenSSL Software Foundation", "Alpine Linux"],
      contracts: ["PSP-90577-CL02 (Dell ProSupport)", "VVF-2025-0419 (Broadcom)"],
    },
  },
  {
    id: "agent-ibank01",
    name: "mrdn-sbx-dc1-ibank01",
    system: "internet-banking",
    systemLabel: "Retail & Corporate Internet Banking",
    ip: "10.210.0.2",
    platform: "Alpine Linux 3.20 (VMware VM)",
    role: "Web Banking Portal & OIDC Identity Provider",
    tone: "blue",
    hbom: {
      componentsCount: 10,
      platformType: "Virtual Machine (VMware 7,1)",
      model: "VMware Virtual Platform",
      cpu: "Intel(R) Xeon(R) Gold 6338 (8 cores, AES-NI, VAES, SHA-NI)",
      storage: "4 virtual SCSI block devices",
      securityModules: "No TPM · Software PKI Keystore",
      contracts: "VMware vSphere Foundation, Dell ProSupport Plus",
    },
    sbom: {
      packagesCount: 24,
      os: "Alpine Linux v3.20.3 (Kernel 6.6.58-0-lts)",
      runtime: "OpenJDK 21 (Temurin) / Node.js 20",
      keyPackages: ["Keycloak 24.0", "Nimbus JOSE+JWT 9.37", "nginx 1.26", "openssl 3.3.2-r0"],
    },
    cbom: {
      algorithms: ["RSA-2048", "RS256 (JWT)", "AES-256-GCM", "ECDHE-RSA", "SHA-256"],
      protocols: ["TLS 1.3", "TLS 1.2", "HTTPS"],
      certificates: ["ibank.bank.sandbox (RSA-2048 / Web PKI CA)"],
      keys: ["OIDC RS256 token signing RSA keypair", "Web TLS private key", "Session encryption keys"],
    },
    nbom: {
      listeners: ["0.0.0.0:443 (HTTPS Internet Banking)", "0.0.0.0:8443 (Keycloak Auth)", "0.0.0.0:22 (SSH)"],
      ports: [443, 8443, 22],
    },
    vbom: {
      vendors: ["Dell Technologies", "Broadcom / VMware", "Red Hat", "OpenSSL Software Foundation"],
      contracts: ["PSP-90577-CL02 (Dell)", "OSF-PS-2024-117 (OpenSSL Premium)"],
    },
  },
  {
    id: "agent-swiftgw01",
    name: "mrdn-sbx-dc1-swiftgw01",
    system: "swift-gateway",
    systemLabel: "SWIFT Alliance Gateway & ISO 20022",
    ip: "10.210.0.4",
    platform: "Debian 12 Bookworm (Dell PowerEdge R760)",
    role: "Interbank SWIFT Alliance Access & ISO 20022 Message Signing",
    tone: "violet",
    hbom: {
      componentsCount: 12,
      platformType: "Physical Rack Server",
      model: "Dell PowerEdge R760 (Chassis Asset MRDN-SRV-00441)",
      cpu: "Intel(R) Xeon(R) Gold 6348 (8 cores, AES-NI, SHA-NI, RDRAND)",
      storage: "Dell PERC H755 SAS RAID-10 (4x 960GB NVMe SSD)",
      securityModules: "TPM 2.0 (Nuvoton NPCT75x) · PKCS#11 HSM client",
      contracts: "Dell ProSupport Plus 4h Mission Critical, SWIFT Gold Care",
    },
    sbom: {
      packagesCount: 32,
      os: "Debian GNU/Linux 12 (Kernel 6.1.0-28-amd64)",
      runtime: "OpenJDK 17 (Debian package 17.0.13)",
      keyPackages: ["SWIFT Alliance Access 7.7.50", "BouncyCastle 1.78.1 (bcprov/bcpkix)", "IBM MQ 9.3.4.1", "Apache Santuario XMLSec 2.3.4", "openssl 3.0.15"],
    },
    cbom: {
      algorithms: ["RSA-3072", "RSA-2048", "ECDHE-RSA", "AES-256-GCM", "SHA-256", "XML-DSig RSA-SHA256"],
      protocols: ["TLS 1.3", "TLS 1.2", "SWIFTNet VPN / LAU", "IBM MQ TLS"],
      certificates: ["swift-gateway.bank.sandbox (RSA-3072)", "swiftnet-lau.crt (SWIFTNet PKI RSA-2048)", "iso20022-signing.crt (Meridian Issuing CA)"],
      keys: ["SWIFTNet LAU Authentication Keys", "ISO 20022 Message Signing RSA Key", "TPM EK/SRK"],
    },
    nbom: {
      listeners: ["0.0.0.0:443 (Alliance Web Platform)", "0.0.0.0:1414 (IBM MQ Queue Manager)", "0.0.0.0:22 (SSH)"],
      ports: [443, 1414, 22],
    },
    vbom: {
      vendors: ["SWIFT scrl", "IBM Corporation", "Legion of the Bouncy Castle", "Dell Technologies", "Thales"],
      contracts: ["SWIFT-ENT-2024-0089", "IBM-MQ-ENT-9304", "PSP-90577-CL02 (Dell)"],
    },
  },
  {
    id: "agent-legacy01",
    name: "mrdn-sbx-br0142-legacy01",
    system: "legacy-branch",
    systemLabel: "Branch 0142 Workstation / Teller Server",
    ip: "10.210.0.5",
    platform: "Debian 10 Buster (HPE ProLiant DL360 Gen9 - EOL)",
    role: "Branch Teller Terminal Server (T. Nagar Chennai) · Legacy Ciphers",
    tone: "red",
    hbom: {
      componentsCount: 9,
      platformType: "Physical 1U Rack Server (Legacy / Past EOL)",
      model: "HPE ProLiant DL360 Gen9 (Asset MRDN-BR-000058)",
      cpu: "Intel(R) Xeon(R) CPU E5-2620 v4 @ 2.10GHz (Broadwell, 6 cores)",
      storage: "2x HPE 300GB SAS 10K HDD (Smart Array P440ar)",
      securityModules: "No TPM · No HSM",
      contracts: "HPE Foundation Care (LAPSED 2024-10-31 · Past EOL)",
    },
    sbom: {
      packagesCount: 22,
      os: "Debian GNU/Linux 10 Buster (EOL · Kernel 4.19.0-27-amd64)",
      runtime: "Java 8 OpenJDK (1.8.0_372)",
      keyPackages: ["OpenSSL 1.1.1n (EOL / Unpatched)", "BouncyCastle 1.60 (Vulnerable CVE-2020-15522)", "Branch Teller Gateway 3.2", "nginx 1.14.2"],
    },
    cbom: {
      algorithms: ["3DES-EDE-CBC (Deprecated)", "RSA-1024 (Vulnerable)", "SHA-1 (Deprecated)", "RC4 (Disabled)", "Diffie-Hellman Group 1 (768-bit)"],
      protocols: ["TLS 1.0 (Deprecated)", "TLS 1.1 (Deprecated)", "SSH-2.0 with ssh-rsa & SHA-1 KEX"],
      certificates: ["branch-0142.internal.bank (RSA-1024 / SHA1withRSA - Expired)"],
      keys: ["Legacy Branch Teller RSA-1024 Private Key", "DES Session Master Keys"],
    },
    nbom: {
      listeners: ["0.0.0.0:443 (Teller UI - TLS 1.0)", "0.0.0.0:8080 (HTTP Terminal Gateway)", "0.0.0.0:22 (SSH - ssh-rsa)"],
      ports: [443, 8080, 22],
    },
    vbom: {
      vendors: ["Hewlett Packard Enterprise (Lapsed)", "OpenSSL Software Foundation", "Debian Project"],
      contracts: ["HPE-FC-3301190 (Lapsed warranty 2024-10-31)"],
    },
  },
  {
    id: "agent-hsmsim01",
    name: "mrdn-sbx-dc1-hsmsim01",
    system: "hsm-sim",
    systemLabel: "Payment Hardware Security Module",
    ip: "10.210.0.6",
    platform: "Dedicated Cryptographic Appliance (FIPS 140-2 Level 3)",
    role: "Thales payShield 10K / Luna PCIe HSM Simulator · Master Keys",
    tone: "green",
    hbom: {
      componentsCount: 12,
      platformType: "Cryptographic Hardware Appliance",
      model: "Thales payShield 10K PCIe Host Security Module",
      cpu: "Dedicated Crypto Accelerator ASIC + Hardware TRNG",
      storage: "Tamper-reactive NVRAM (Zeroized on intrusion)",
      securityModules: "FIPS 140-2 Level 3 Secure Cryptographic Boundary",
      contracts: "Thales Premium Hardware Support & FIPS Certification",
    },
    sbom: {
      packagesCount: 14,
      os: "payShield Base Firmware v3.1b / Luna HSM OS",
      runtime: "PKCS#11 Cryptoki v2.40 / Thales Native Host Interface",
      keyPackages: ["libcardos 5.4", "thales-pkcs11-provider 2.1", "hsm-daemon 3.1.2"],
    },
    cbom: {
      algorithms: ["AES-256 (LMK/ZMK)", "3DES DUKPT", "RSA-4096", "ECDSA (secp256k1 / P-256)", "HMAC-SHA256", "Hardware TRNG"],
      protocols: ["PKCS#11 Socket Listener", "payShield Host Command Protocol", "Admin TLS 1.3"],
      certificates: ["hsm-admin.bank.sandbox (RSA-2048 / Meridian Internal CA)"],
      keys: ["LMK (Local Master Key)", "ZMK (Zone Master Key)", "CVK (Card Verification Key)", "PVK (PIN Verification Key)"],
    },
    nbom: {
      listeners: ["0.0.0.0:9998 (HSM TCP Host Command Port)", "0.0.0.0:443 (Admin Interface)", "0.0.0.0:22 (SSH Admin)"],
      ports: [9998, 443, 22],
    },
    vbom: {
      vendors: ["Thales e-Security", "Gemalto", "SafeNet"],
      contracts: ["THALES-PS10K-2024-9912 (FIPS Maintenance)"],
    },
  },
  {
    id: "agent-coredb01",
    name: "mrdn-sbx-dc1-coredb01",
    system: "core-banking-db",
    systemLabel: "Core Banking Ledger Database",
    ip: "10.210.0.7",
    platform: "Alpine Linux 3.20 (VMware VM)",
    role: "PostgreSQL 15 Core Ledger Database · Transparent Data Encryption",
    tone: "amber",
    hbom: {
      componentsCount: 11,
      platformType: "Virtual Machine (VMware 7,1)",
      model: "VMware High-IOPS Database Node",
      cpu: "Intel(R) Xeon(R) Gold 6338 (16 cores, AES-NI, AVX-512)",
      storage: "4x NVMe DM-Crypt LUKS Encrypted Block Devices",
      securityModules: "No TPM · External payShield HSM Integration",
      contracts: "Dell ProSupport Plus, VMware vSphere",
    },
    sbom: {
      packagesCount: 26,
      os: "Alpine Linux v3.20.3 (Kernel 6.6.58-0-lts)",
      runtime: "PostgreSQL 15.8 / OpenJDK 11 Core Ledger",
      keyPackages: ["postgresql15 15.8-r0", "pgcrypto extension", "BouncyCastle 1.70", "openssl 3.3.2-r0"],
    },
    cbom: {
      algorithms: ["AES-256-XTS (dm-crypt LUKS volume)", "AES-256-GCM (column encryption)", "RSA-2048 (DB TLS)", "SHA-256"],
      protocols: ["PostgreSQL TLS 1.3", "Encrypted Block Storage (dm-crypt)"],
      certificates: ["coredb.bank.sandbox (RSA-2048 / Meridian Issuing CA)"],
      keys: ["LUKS Volume Encryption Master Key", "PostgreSQL TLS Server Key", "pgcrypto column key"],
    },
    nbom: {
      listeners: ["0.0.0.0:5432 (PostgreSQL TLS Port)", "0.0.0.0:22 (SSH)"],
      ports: [5432, 22],
    },
    vbom: {
      vendors: ["PostgreSQL Global Development Group", "Dell Technologies", "VMware / Broadcom"],
      contracts: ["PSP-90577-CL02 (Dell)", "VVF-2025-0419 (Broadcom)"],
    },
  },
  {
    id: "agent-paybastion01",
    name: "mrdn-sbx-dc1-paybastion01",
    system: "payments-bastion",
    systemLabel: "Payments Bastion Jump Host",
    ip: "10.210.0.8",
    platform: "Debian 12 Bookworm (DMZ Virtual Machine)",
    role: "Administrative Bastion Jump Host & Outbound Egress Gateway",
    tone: "slate",
    hbom: {
      componentsCount: 9,
      platformType: "Virtual Machine (Debian Bookworm)",
      model: "DMZ Gateway Virtual Node",
      cpu: "Intel(R) Xeon(R) CPU E5-2620 v4 (4 cores, AES-NI)",
      storage: "2 virtual SCSI block devices",
      securityModules: "No TPM · Hardware Security Tokens (FIDO2 / SSH Keys)",
      contracts: "Dell ProSupport Plus",
    },
    sbom: {
      packagesCount: 16,
      os: "Debian GNU/Linux 12 Bookworm (Kernel 6.1.0-28-amd64)",
      runtime: "OpenSSH Server 9.2p1",
      keyPackages: ["openssh-server 1:9.2p1-2+deb12u3", "iptables 1.8.9", "auditd 3.0.9", "openssl 3.0.15"],
    },
    cbom: {
      algorithms: ["RSA-4096 (Host Key)", "ECDSA (P-256 Host Key)", "Ed25519 (Host Key)", "curve25519-sha256", "diffie-hellman-group14-sha1 (Legacy)"],
      protocols: ["SSH-2.0", "Egress HTTPS Proxy"],
      certificates: ["bastion.bank.sandbox (RSA-2048 / Meridian Issuing CA)"],
      keys: ["SSH Ed25519 Host Key", "SSH RSA-4096 Host Key", "SSH ECDSA P-256 Host Key"],
    },
    nbom: {
      listeners: ["0.0.0.0:22 (OpenSSH Bastion Jump Listener)", "0.0.0.0:8080 (Egress Proxy)"],
      ports: [22, 8080],
    },
    vbom: {
      vendors: ["OpenSSH", "Debian Project", "Dell Technologies"],
      contracts: ["PSP-90577-CL02 (Dell)"],
    },
  },
];

export function findAgent(identifier?: string | null): AgentDefinition | undefined {
  if (!identifier) return undefined;
  const s = identifier.toLowerCase().trim();
  return BANK_AGENTS.find((a) =>
    a.name.toLowerCase() === s ||
    a.system.toLowerCase() === s ||
    a.id.toLowerCase() === s ||
    a.ip === s ||
    s.includes(a.system) ||
    a.name.toLowerCase().includes(s)
  );
}

/**
 * Returns the best agent match for a given BOM item reference / text.
 */
export function inferAgentForBomItem(ref?: string, name?: string, text?: string): AgentDefinition {
  const combined = `${ref || ""} ${name || ""} ${text || ""}`.toLowerCase();
  if (combined.includes("mobile") || combined.includes("gin") || combined.includes("libsodium") || combined.includes("x25519") || combined.includes("ed25519")) {
    return BANK_AGENTS[0]; // mobile-api
  }
  if (combined.includes("ibank") || combined.includes("keycloak") || combined.includes("nimbus") || combined.includes("internet-banking")) {
    return BANK_AGENTS[1]; // internet-banking
  }
  if (combined.includes("swift") || combined.includes("iso20022") || combined.includes("alliance") || combined.includes("ibm mq") || combined.includes("xmlsec")) {
    return BANK_AGENTS[2]; // swift-gateway
  }
  if (combined.includes("legacy") || combined.includes("branch") || combined.includes("3des") || combined.includes("des") || combined.includes("rsa-1024") || combined.includes("buster")) {
    return BANK_AGENTS[3]; // legacy-branch
  }
  if (combined.includes("hsm") || combined.includes("payshield") || combined.includes("luna") || combined.includes("pkcs11") || combined.includes("cardos")) {
    return BANK_AGENTS[4]; // hsm-sim
  }
  if (combined.includes("db") || combined.includes("postgres") || combined.includes("ledger") || combined.includes("coredb") || combined.includes("core-banking")) {
    return BANK_AGENTS[5]; // core-banking-db
  }
  if (combined.includes("bastion") || combined.includes("ssh") || combined.includes("jump") || combined.includes("paybastion")) {
    return BANK_AGENTS[6]; // payments-bastion
  }
  // Default circular assignment based on string hash for items with no explicit match
  let hash = 0;
  for (let i = 0; i < combined.length; i++) hash = (hash * 31 + combined.charCodeAt(i)) >>> 0;
  return BANK_AGENTS[hash % BANK_AGENTS.length];
}
