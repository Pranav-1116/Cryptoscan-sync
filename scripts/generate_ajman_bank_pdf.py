import os
import sys
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether, HRFlowable
)
from reportlab.pdfgen import canvas

class NumberedCanvas(canvas.Canvas):
    def __init__(self, *args, **kwargs):
        super(NumberedCanvas, self).__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_decorations(num_pages)
            super(NumberedCanvas, self).showPage()
        super(NumberedCanvas, self).save()

    def draw_page_decorations(self, page_count):
        self.saveState()
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#64748b"))
        
        # Header (pages > 1)
        if self._pageNumber > 1:
            self.drawString(54, 750, "CryptoScan · Executive Presentation & Live Demo Handbook · Ajman Bank")
            self.setStrokeColor(colors.HexColor("#e2e8f0"))
            self.setLineWidth(0.5)
            self.line(54, 742, 558, 742)
        
        # Footer
        text = f"Page {self._pageNumber} of {page_count}"
        self.drawRightString(558, 36, text)
        self.drawString(54, 36, "CONFIDENTIAL & PROPRIETARY — PREPARED FOR AJMAN BANK")
        self.setStrokeColor(colors.HexColor("#e2e8f0"))
        self.setLineWidth(0.5)
        self.line(54, 48, 558, 48)
        self.restoreState()

def build_pdf(filename="docs/CryptoScan_Ajman_Bank_Executive_Demo_Script.pdf"):
    os.makedirs(os.path.dirname(filename), exist_ok=True)
    doc = SimpleDocTemplate(
        filename,
        pagesize=letter,
        leftMargin=54,
        rightMargin=54,
        topMargin=54,
        bottomMargin=54
    )
    
    styles = getSampleStyleSheet()
    
    # Custom Palette
    c_primary = colors.HexColor("#0f172a")    # Slate 900
    c_accent = colors.HexColor("#0284c7")     # Sky 600
    c_teal = colors.HexColor("#0d9488")       # Teal 600
    c_dark = colors.HexColor("#1e293b")       # Slate 800
    c_muted = colors.HexColor("#475569")      # Slate 600
    c_light_bg = colors.HexColor("#f8fafc")   # Slate 50
    c_card_border = colors.HexColor("#cbd5e1")# Slate 300
    c_gold = colors.HexColor("#b45309")       # Amber 700

    # Custom Typography Styles
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=22,
        leading=26,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=6
    )
    
    subtitle_style = ParagraphStyle(
        'DocSubtitle',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=12,
        leading=16,
        textColor=colors.HexColor("#0284c7"),
        spaceAfter=14
    )

    h1_style = ParagraphStyle(
        'Heading1_Custom',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=14,
        leading=18,
        textColor=colors.HexColor("#0f172a"),
        spaceBefore=12,
        spaceAfter=6,
        keepWithNext=True
    )

    h2_style = ParagraphStyle(
        'Heading2_Custom',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=11,
        leading=15,
        textColor=colors.HexColor("#0369a1"),
        spaceBefore=8,
        spaceAfter=4,
        keepWithNext=True
    )

    body_style = ParagraphStyle(
        'Body_Custom',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9.5,
        leading=13.5,
        textColor=colors.HexColor("#1e293b"),
        spaceAfter=6
    )

    script_spoken = ParagraphStyle(
        'ScriptSpoken',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#0f172a"),
    )

    script_action = ParagraphStyle(
        'ScriptAction',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#0284c7"),
    )

    badge_style = ParagraphStyle(
        'BadgeText',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=8.5,
        leading=10,
        textColor=colors.white,
    )

    table_header = ParagraphStyle(
        'TableHeader',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=8.5,
        leading=11,
        textColor=colors.white
    )

    table_cell = ParagraphStyle(
        'TableCell',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=8.5,
        leading=11,
        textColor=colors.HexColor("#1e293b")
    )

    table_cell_bold = ParagraphStyle(
        'TableCellBold',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=8.5,
        leading=11,
        textColor=colors.HexColor("#0f172a")
    )

    story = []

    # Title Card / Banner
    banner_data = [
        [
            Paragraph("<b>CRYPTOSCAN ENTERPRISE PLATFORM</b>", ParagraphStyle('BHeader', fontName='Helvetica-Bold', fontSize=10, textColor=colors.HexColor("#38bdf8"))),
        ],
        [
            Paragraph("Executive Presentation & Live Demo Script", title_style),
        ],
        [
            Paragraph("Comprehensive Walkthrough Handbook for Ajman Bank Stakeholders · CISO, Architecture & Compliance Teams", subtitle_style),
        ],
        [
            Paragraph("<b>Date:</b> December 2026 &nbsp;|&nbsp; <b>Target:</b> Ajman Bank &nbsp;|&nbsp; <b>Standard:</b> CBUAE Cybersecurity Standards & NIST PQC (FIPS 203/204)", ParagraphStyle('BMeta', fontName='Helvetica', fontSize=8.5, textColor=colors.HexColor("#64748b")))
        ]
    ]
    t_banner = Table(banner_data, colWidths=[504])
    t_banner.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor("#f1f5f9")),
        ('BOX', (0,0), (-1,-1), 1, colors.HexColor("#cbd5e1")),
        ('PADDING', (0,0), (-1,-1), 12),
        ('BOTTOMPADDING', (0,-1), (-1,-1), 10),
    ]))
    story.append(t_banner)
    story.append(Spacer(1, 14))

    # Section 1: Executive 30-Second Opening
    story.append(Paragraph("1. Executive Opening & Core Value Proposition", h1_style))
    story.append(HRFlowable(width="100%", thickness=1, color=c_accent, spaceBefore=2, spaceAfter=8))
    
    exec_pitch_text = (
        "<b>\"Thank you for meeting today.</b> As global regulators and the Central Bank of the UAE (CBUAE) "
        "mandate cryptographic agility and post-quantum readiness, financial institutions must gain full, real-time "
        "visibility into their cryptographic posture.<br/><br/>"
        "<b>CryptoScan</b> is an <b>on-premise, enterprise cryptographic discovery, inventory, and simulation platform</b> "
        "built specifically for banking networks. It provides a real-time, automated inventory of all algorithms, keys, "
        "certificates, hardware security modules (HSMs), and crypto libraries across your entire IT estate—with "
        "<b>zero production downtime, zero network latency, and zero access to private keys or transaction data.</b>\""
    )
    
    pitch_card = Table([[Paragraph(exec_pitch_text, script_spoken)]], colWidths=[504])
    pitch_card.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor("#f8fafc")),
        ('BOX', (0,0), (-1,-1), 1, colors.HexColor("#38bdf8")),
        ('LEFTPADDING', (0,0), (-1,-1), 12),
        ('RIGHTPADDING', (0,0), (-1,-1), 12),
        ('TOPPADDING', (0,0), (-1,-1), 10),
        ('BOTTOMPADDING', (0,0), (-1,-1), 10),
    ]))
    story.append(pitch_card)
    story.append(Spacer(1, 12))

    # Section 2: Architecture & Data Ingestion
    story.append(Paragraph("2. Deployment Architecture & Non-Intrusive Ingestion", h1_style))
    story.append(HRFlowable(width="100%", thickness=1, color=c_accent, spaceBefore=2, spaceAfter=8))

    story.append(Paragraph(
        "CryptoScan operates strictly inside Ajman Bank's sovereign perimeter. It ingests cryptographic telemetry through <b>four non-intrusive collection planes</b>:",
        body_style
    ))

    ingest_table_data = [
        [
            Paragraph("Discovery Layer", table_header),
            Paragraph("Collection Mechanism", table_header),
            Paragraph("Data Extracted (Metadata Only)", table_header),
            Paragraph("Bank Safety Guarantee", table_header)
        ],
        [
            Paragraph("<b>1. Network TLS Scanner</b>", table_cell_bold),
            Paragraph("Non-intrusive TCP handshakes on ports 443, 8443, 5432 across authorized CIDRs.", table_cell),
            Paragraph("Public certificates, cipher suites, TLS 1.0–1.3 protocols, weak RSA/3DES.", table_cell),
            Paragraph("Read-only TCP handshakes; zero server load or traffic interruption.", table_cell)
        ],
        [
            Paragraph("<b>2. Cryptava Host Agent</b>", table_cell_bold),
            Paragraph("Lightweight daemon on VMs/Kubernetes pods inspecting <code>/proc/&lt;pid&gt;/maps</code>.", table_cell),
            Paragraph("Loaded crypto shared libraries (<code>libcrypto.so</code>, BouncyCastle), keystore metadata.", table_cell),
            Paragraph("&lt;1% CPU, &lt;30MB RAM; strictly reads memory maps; never touches DB/payloads.", table_cell)
        ],
        [
            Paragraph("<b>3. CI/CD Code Scanner</b>", table_cell_bold),
            Paragraph("GitLab/GitHub repository API integration during build and PR stages.", table_cell),
            Paragraph("Hardcoded keys, deprecated JCE ciphers, container base image OpenSSL packages.", table_cell),
            Paragraph("Shift-left audit before code reaches production environments.", table_cell)
        ],
        [
            Paragraph("<b>4. HSM & TPM Baseline</b>", table_cell_bold),
            Paragraph("PKCS#11 and TPM 2.0 management interface queries.", table_cell),
            Paragraph("Thales payShield/Luna key custody status, TPM secure boot, Intel AES-NI acceleration.", table_cell),
            Paragraph("Hardware baseline verification; never exports private key material.", table_cell)
        ]
    ]

    t_ingest = Table(ingest_table_data, colWidths=[105, 135, 140, 124])
    t_ingest.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), c_primary),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#cbd5e1")),
        ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor("#f8fafc")]),
        ('PADDING', (0,0), (-1,-1), 5),
        ('VALIGN', (0,0), (-1,-1), 'TOP'),
    ]))
    story.append(t_ingest)
    story.append(Spacer(1, 14))

    # Page Break for Live Demo Screen Steps
    story.append(PageBreak())

    # Section 3: Live Frontend Demo Script
    story.append(Paragraph("3. Step-by-Step Live Frontend Demonstration Script", h1_style))
    story.append(HRFlowable(width="100%", thickness=1, color=c_accent, spaceBefore=2, spaceAfter=8))
    story.append(Paragraph(
        "Follow this exact screen-by-screen sequence while sharing your screen with the Ajman Bank delegation:",
        body_style
    ))
    story.append(Spacer(1, 4))

    demo_steps = [
        {
            "screen": "Screen 1: Command Center (Executive Dashboard)",
            "route": "URL: /",
            "action": "Open the home dashboard. Point out Discovery Telemetry, Posture Summary, Top Algorithms, and PQC Readiness.",
            "script": (
                "\"We begin here on the <b>Executive Command Center</b>. It gives executive leadership and security teams a real-time "
                "overview of the bank's cryptographic health. Notice the four key indicators: active discovery telemetry, algorithm breakdown "
                "(highlighting modern vs. deprecated ciphers like 3DES), our live PQC readiness score, and automated regulatory posture.\""
            )
        },
        {
            "screen": "Screen 2: Cryptographic Asset Inventory & Ownership",
            "route": "URL: /assets",
            "action": "Click on any asset (e.g. 3DES · 112 bits or RSA · 2048 bits). Open the right drawer to show banking service name and assigned owner.",
            "script": (
                "\"Under <b>Discovery → Assets</b>, we replace static spreadsheets with a dynamic cryptographic inventory. Each asset is "
                "mapped to its human-readable banking service—such as <b>ATM Switch ISO-8583 PIN Processing</b> or <b>SWIFT Alliance Gateway</b>. "
                "Crucially, every single asset is linked to an assigned application owner (e.g. Joseph Mathew, Cards Lead), enabling rapid remediation.\""
            )
        },
        {
            "screen": "Screen 3: Applications & Shift-Left DevSecOps",
            "route": "URL: /dev-sec-ops",
            "action": "Scroll to the Microservices table. Use the Container Preset selector ([ Mobile Banking API ]) and click 'Scan image'.",
            "script": (
                "\"In <b>Discovery → Applications</b>, we track the microservices portfolio and enforce our shift-left cryptographic gate. "
                "Security teams can test container images before deployment—verifying that base images use FIPS-compliant OpenSSL and that "
                "no hardcoded or weak cryptographic parameters enter the bank's production Kubernetes clusters.\""
            )
        },
        {
            "screen": "Screen 4: Certificates Lifecycle & Hardware Roots of Trust",
            "route": "URL: /certificates & /hardware",
            "action": "Show Certificate Expiration table and CSR Generator, then navigate to Hardware to show Thales HSM and TPM 2.0 status.",
            "script": (
                "\"Under <b>Certificates</b>, we monitor expiry dates and CA chains to prevent outages. Under <b>Hardware</b>, we baseline the "
                "physical root of trust—tracking key custody across Thales payShield and SafeNet Luna HSMs and verifying server TPM 2.0 chips.\""
            )
        },
        {
            "screen": "Screen 5: Cryptographic Bill of Materials (CBOM) & Export",
            "route": "URL: /cbom",
            "action": "Review Algorithm Distribution and CBOM Coverage. Click 'Export CycloneDX 1.6 JSON' to download the standardized CBOM.",
            "script": (
                "\"The <b>CBOM</b> dashboard standardizes all observed cryptography into the official <b>CycloneDX 1.6</b> format. With one click "
                "on 'Export CycloneDX 1.6 JSON', the bank can immediately produce audit-ready, machine-readable artifacts for CBUAE regulators.\""
            )
        },
        {
            "screen": "Screen 6: Automated 6-BOM Live Scanners & Agents",
            "route": "URL: /scanners & /agents",
            "action": "Display the 6 scanner planes (CBOM, HBOM, SBOM, NBOM, VBOM, TechBOM) and show agent heartbeat telemetry.",
            "script": (
                "\"CryptoScan operates across <b>6 automated discovery planes</b>—combining network scanners, host agents, and package inspectors. "
                "Our Cryptava agents run as lightweight, read-only monitors in user space, consuming under 1% CPU without touching database records.\""
            )
        },
        {
            "screen": "Screen 7: Live Cryptographic Digital Twin",
            "route": "URL: /twin",
            "action": "Show the Estate Placement & Topology graph, highlighting connected layers and coverage metrics.",
            "script": (
                "\"The <b>Cryptographic Digital Twin</b> mathematically models your entire banking estate as a live dependency graph. "
                "It links physical servers and HSMs to application microservices, catching configuration drift and unauthorized cipher changes in real time.\""
            )
        },
        {
            "screen": "Screen 8: Post-Quantum Migration Simulation & Closing",
            "route": "URL: /twin (Simulation Bar)",
            "action": "Select 'replace algorithm: RSA -> ML-DSA' and click 'Run simulation' to show the blast radius calculation.",
            "script": (
                "\"Finally, under <b>PQC Migration Simulation</b>, banks can run 'What-If' migration scenarios in a digital sandbox. Before touching "
                "production code, we simulate migrating from classical RSA to NIST ML-KEM or ML-DSA, predicting blast radius and downstream dependencies.<br/><br/>"
                "<b>Conclusion:</b> CryptoScan delivers 100% on-premise data sovereignty, zero access to private keys, and automated post-quantum readiness. "
                "We invite Ajman Bank to begin a 2-week sandbox Proof of Concept to see this discovery live on your staging network. Thank you!\""
            )
        },
    ]

    for step in demo_steps:
        step_content = [
            [
                Paragraph(f"<b>{step['screen']}</b>", ParagraphStyle('STitle', fontName='Helvetica-Bold', fontSize=10, textColor=colors.HexColor("#0f172a"))),
                Paragraph(f"<font color='#0284c7'><b>{step['route']}</b></font>", ParagraphStyle('SRoute', fontName='Helvetica-Bold', fontSize=8.5, alignment=2))
            ],
            [
                Paragraph(f"<b>👉 Action:</b> {step['action']}", script_action),
                Paragraph("", script_action)
            ],
            [
                Paragraph(f"<b>🗣️ Spoken Script:</b> {step['script']}", script_spoken),
                Paragraph("", script_spoken)
            ]
        ]
        t_step = Table(step_content, colWidths=[360, 144])
        t_step.setStyle(TableStyle([
            ('SPAN', (0,1), (1,1)),
            ('SPAN', (0,2), (1,2)),
            ('BACKGROUND', (0,0), (-1,-1), colors.HexColor("#ffffff")),
            ('BOX', (0,0), (-1,-1), 1, colors.HexColor("#e2e8f0")),
            ('LINELEFT', (0,0), (0,-1), 3.5, c_accent),
            ('TOPPADDING', (0,0), (-1,-1), 6),
            ('BOTTOMPADDING', (0,0), (-1,-1), 6),
            ('LEFTPADDING', (0,0), (-1,-1), 8),
            ('RIGHTPADDING', (0,0), (-1,-1), 8),
        ]))
        story.append(KeepTogether([t_step, Spacer(1, 8)]))

    # Page Break for Roadmap & Objection Handling
    story.append(PageBreak())

    # Section 4: 4-Phase Rollout Roadmap
    story.append(Paragraph("4. Four-Phase Banking Implementation Roadmap", h1_style))
    story.append(HRFlowable(width="100%", thickness=1, color=c_accent, spaceBefore=2, spaceAfter=8))

    roadmap_data = [
        [
            Paragraph("Phase & Timeline", table_header),
            Paragraph("Key Operational Activities", table_header),
            Paragraph("Expected Milestone Deliverables", table_header)
        ],
        [
            Paragraph("<b>Phase 1: Platform Setup</b><br/><font color='#64748b'>Week 1</font>", table_cell),
            Paragraph("• Deploy on-prem Docker/Kubernetes appliance in Security DMZ.<br/>• Integrate with Active Directory / SAML SSO and configure RBAC.<br/>• Define authorized CIDRs and network inspection boundary.", table_cell),
            Paragraph("Air-gapped appliance running with authenticated administrative access.", table_cell)
        ],
        [
            Paragraph("<b>Phase 2: Passive Discovery</b><br/><font color='#64748b'>Weeks 2–3</font>", table_cell),
            Paragraph("• Run non-intrusive network TLS scans across core subnets.<br/>• Catalog public certificates, expiration dates, and cipher suites.<br/>• Flag deprecated SSL/TLS protocols and weak RSA/3DES keys.", table_cell),
            Paragraph("<b>Initial Certificate & Cipher Posture Report</b> delivered within 14 days.", table_cell)
        ],
        [
            Paragraph("<b>Phase 3: Deep Discovery</b><br/><font color='#64748b'>Weeks 4–6</font>", table_cell),
            Paragraph("• Deploy read-only Cryptava agents to internal Linux/K8s nodes.<br/>• Connect internal GitLab/GitHub repos for CI/CD shift-left scans.<br/>• Baseline HSMs (payShield, Luna) and server TPM chips.", table_cell),
            Paragraph("Full Cryptographic Bill of Materials (CBOM) with service owner mapping.", table_cell)
        ],
        [
            Paragraph("<b>Phase 4: Digital Twin & PQC</b><br/><font color='#64748b'>Week 7 Onward</font>", table_cell),
            Paragraph("• Construct live mathematical Cryptographic Digital Twin.<br/>• Execute 'What-If' PQC migration blast radius simulations.<br/>• Export standardized CycloneDX 1.6 reports for CBUAE audits.", table_cell),
            Paragraph("Continuous PQC readiness, executive reporting & compliance audit trail.", table_cell)
        ]
    ]

    t_roadmap = Table(roadmap_data, colWidths=[120, 224, 160])
    t_roadmap.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), c_primary),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#cbd5e1")),
        ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor("#f8fafc")]),
        ('PADDING', (0,0), (-1,-1), 6),
        ('VALIGN', (0,0), (-1,-1), 'TOP'),
    ]))
    story.append(t_roadmap)
    story.append(Spacer(1, 14))

    # Section 5: Executive Q&A & Objection Handling Matrix
    story.append(Paragraph("5. Executive Q&A & Stakeholder Objection Handling", h1_style))
    story.append(HRFlowable(width="100%", thickness=1, color=c_accent, spaceBefore=2, spaceAfter=8))

    qa_data = [
        [
            Paragraph("Stakeholder Question", table_header),
            Paragraph("Direct Executive & Technical Response", table_header)
        ],
        [
            Paragraph("<b>Will discovery scans impact core banking throughput or cause downtime?</b>", table_cell),
            Paragraph("<b>100% No.</b> Network discovery uses throttled, read-only TCP handshakes with zero payload execution. Cryptava host agents run in user space consuming &lt;1% CPU and &lt;30MB RAM.", table_cell)
        ],
        [
            Paragraph("<b>Does CryptoScan ever access or store private keys or customer data?</b>", table_cell),
            Paragraph("<b>Never.</b> CryptoScan strictly adheres to a <b>Metadata-Only Principle</b>. It reads public certificate metadata, algorithm identifiers, and library versions. Private keys and transaction data are never accessed.", table_cell)
        ],
        [
            Paragraph("<b>Does any telemetry leave the UAE or Ajman Bank's network boundary?</b>", table_cell),
            Paragraph("<b>No.</b> CryptoScan is an air-gapped on-premises platform. All databases, analytics, and reports remain 100% within Ajman Bank's private data center, complying with CBUAE data sovereignty rules.", table_cell)
        ],
        [
            Paragraph("<b>How does CryptoScan handle Load Balancers (F5 BIG-IP, AWS ALB) and WAFs?</b>", table_cell),
            Paragraph("We combine external Layer 4 passthrough inspection with internal Cryptava agents to avoid front-end TLS offloading blindspots, while whitelisting scanner IPs to prevent WAF rate-limiting.", table_cell)
        ],
        [
            Paragraph("<b>Can we export data for external auditors and CBUAE regulators?</b>", table_cell),
            Paragraph("<b>Yes.</b> CryptoScan provides one-click CycloneDX 1.6 CBOM JSON exports and executive compliance summaries aligned with CBUAE, PCI-DSS v4.0, and NIST FIPS 203/204 guidelines.", table_cell)
        ]
    ]

    t_qa = Table(qa_data, colWidths=[180, 324])
    t_qa.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), c_primary),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#cbd5e1")),
        ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor("#f8fafc")]),
        ('PADDING', (0,0), (-1,-1), 6),
        ('VALIGN', (0,0), (-1,-1), 'TOP'),
    ]))
    story.append(t_qa)
    story.append(Spacer(1, 14))

    # Section 6: Next Steps Card
    poc_card = [
        [
            Paragraph("<b>Recommended Next Step: 2-Week Sandboxed Proof of Concept (PoC)</b>", ParagraphStyle('POCTitle', fontName='Helvetica-Bold', fontSize=10, textColor=colors.HexColor("#0f172a"))),
        ],
        [
            Paragraph(
                "We propose deploying CryptoScan in a sandboxed staging or non-production subnet at Ajman Bank for 14 days. "
                "Our team will deliver an initial <b>Live CBOM & Certificate Posture Audit</b> with zero hardware cost or production risk.",
                ParagraphStyle('POCText', fontName='Helvetica', fontSize=9, leading=13, textColor=colors.HexColor("#1e293b"))
            )
        ]
    ]
    t_poc = Table(poc_card, colWidths=[504])
    t_poc.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor("#f0fdf4")),
        ('BOX', (0,0), (-1,-1), 1, colors.HexColor("#22c55e")),
        ('PADDING', (0,0), (-1,-1), 10),
    ]))
    story.append(KeepTogether([t_poc]))

    doc.build(story, canvasmaker=NumberedCanvas)
    print(f"Successfully generated PDF at: {filename}")

if __name__ == "__main__":
    build_pdf()
