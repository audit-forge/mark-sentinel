"""
Academy site builder for RiskRaven Arckon

Public API:
    def build(root: pathlib.Path) -> bytes

Returns a self-contained HTML page (bytes) with no external dependencies.
"""
from __future__ import annotations
import html
import pathlib
import re
from typing import Dict, List

SECTIONS = [
    ("overview", "Overview"),
    ("prereqs", "Prerequisites"),
    ("macos", "macOS"),
    ("windows", "Windows"),
    ("linux", "Linux"),
    ("docker", "Docker"),
    ("first-scan", "First Scan"),
    ("profiles", "Profiles"),
    ("severity", "Severity Levels"),
    ("status", "Finding Status"),
    ("tabs", "Dashboard Tabs"),
    ("command", "Command Center"),
    ("agent-registry", "Agent Registry"),
    ("tenant-isolation", "Tenant Isolation"),
    ("mcp-security", "MCP Security"),
    ("customer-lifecycle", "Customer Lifecycle"),
    ("settings", "Settings"),
    ("templates", "Policy Templates"),
    ("alerts", "Alerts & Notifications"),
    ("protected-files", "Protected Files Monitoring"),
    ("protected-cloud-assets", "Protected Cloud Assets"),
    ("etmf-completeness", "eTMF Completeness"),
    ("model-monitoring", "Model Monitoring"),
    ("data-provenance", "Data Provenance"),
    ("siem-tools", "SIEM & Tool Integrations"),
    ("ai-spend", "AI Spend"),
    ("catalog", "Check Catalog"),
    ("troubleshoot", "Troubleshooting"),
]


def _escape(s: str) -> str:
    return html.escape(s, quote=False)


def _read_checks(root: pathlib.Path) -> Dict[str, List[Dict[str, str]]]:
    checks_dir = root / 'checks'
    out: Dict[str, List[Dict[str, str]]] = {}
    if not checks_dir.exists():
        return out

    md_files = sorted(checks_dir.glob('AI-*.md'))
    header_re = re.compile(r"^##\s*(AI-[A-Z]+-\d{3})\s*:\s*(.+)", re.IGNORECASE)
    severity_re = re.compile(r"\*\*Severity:\*\*\s*(\w+)", re.IGNORECASE)
    section_re = re.compile(r"^###\s*(.+)$")

    for p in md_files:
        text = p.read_text(encoding='utf-8')
        lines = text.splitlines()
        check_id = None
        title = None
        severity = ''
        sections = {}
        cur = None
        buf = []
        for ln in lines:
            if not check_id:
                m = header_re.match(ln)
                if m:
                    check_id = m.group(1).strip()
                    title = m.group(2).strip()
                    continue
            m2 = severity_re.search(ln)
            if m2:
                severity = m2.group(1).strip().upper()
            m3 = section_re.match(ln)
            if m3:
                if cur and buf:
                    sections[cur] = "\n".join(buf).strip()
                cur = m3.group(1).strip()
                buf = []
                continue
            if cur:
                buf.append(ln)
        if cur and buf:
            sections[cur] = "\n".join(buf).strip()

        if not check_id:
            # fallback: use filename
            check_id = p.stem
            title = p.stem
        # category is the middle token AI-DEPLOY-001 -> AI-DEPLOY
        cat = check_id.split('-')[1] if '-' in check_id else 'MISC'
        out.setdefault(cat, []).append({
            'id': check_id,
            'title': title or '',
            'severity': severity or 'UNKNOWN',
            'description': sections.get('Description', ''),
            'smb': sections.get('SMB Explanation', ''),
            'pass': sections.get('PASS Criteria', ''),
            'fail': sections.get('FAIL Criteria', ''),
            'remediation': sections.get('Remediation', ''),
        })
    # ensure ordered categories by requested order
    return out


def build(root: pathlib.Path, page: str | None = None) -> bytes:
    """Return full HTML bytes for an Academy page.

    Each item in the left navigation now has its own URL:
        /academy             -> overview
        /academy/<section>   -> that section's dedicated page
        /academy/cat-<id>    -> that check catalog category
    """
    root = pathlib.Path(root)
    checks = _read_checks(root)

    # Order for catalog categories
    cat_order = [
        'AI-DEPLOY', 'AI-RUNTIME', 'AI-AGENT', 'AI-GOV', 'AI-INP', 'AI-OUT', 'AI-SUPPLY'
    ]

    # build nav links (static sections + dynamic catalog group links)
    nav_items = []
    for sid, title in SECTIONS:
        nav_items.append((sid, title))
    for c in cat_order:
        if c in checks:
            nav_items.append((f'cat-{c}', f'Catalog: {c}'))
    for c in sorted(checks.keys()):
        if c not in cat_order:
            nav_items.append((f'cat-{c}', f'Catalog: {c}'))

    # Normalize requested page; fall back to overview for unknown/missing values
    requested = (page or 'overview').strip('/')
    if requested not in {sid for sid, _ in nav_items}:
        requested = 'overview'

    def badge_for(sev: str) -> str:
        sev_u = (sev or '').upper()
        if 'CRIT' in sev_u:
            return '<span class="sev critical">CRITICAL</span>'
        if 'HIGH' in sev_u:
            return '<span class="sev high">HIGH</span>'
        if 'MED' in sev_u:
            return '<span class="sev medium">MEDIUM</span>'
        if 'LOW' in sev_u:
            return '<span class="sev low">LOW</span>'
        return '<span class="sev unknown">UNKNOWN</span>'

    # Sections content (static parts pulled from spec)
    def section_html(id_, title, content):
        return f'<section id="{_escape(id_)}" class="doc-section"><h2>{_escape(title)}</h2>{content}</section>'

    # Static content blocks
    overview = ("<p>RiskRaven Arckon is an AI security audit platform. It scans AI deployments for STIG/NIST/OWASP compliance. "
                "Two components: server (dashboard) and agent (installed on each device).</p>"
                "<p>Arckon now supports NIST AI RMF 1.0 and SR 26-2 (April 2026 model risk guidance) for financial sector deployments.</p>"
                "<p><b>What's new in v1.3.0:</b> Agent Registry with review dates and needs-attention filtering, hardened tenant isolation, "
                "MCP discovery cutoff and process privacy, customer lifecycle reservation/revocation, and Okta-ready synthetic identity preview.</p>")

    prereqs = ("<ul>"
               "<li>Python 3.11 or later (required on every machine)</li>"
               "<li>Git (required on the server machine for initial install)</li>"
               "<li>GitHub access — SSH key or Personal Access Token (PAT). "
               "GitHub does not accept passwords for git operations. "
               "To create a PAT: GitHub → Settings → Developer settings → "
               "Personal access tokens → Generate new token (classic) → select <b>repo</b> scope.</li>"
               "<li>Network access between agents and the server machine</li>"
               "<li>Admin/root privileges for service installation</li>"
               "</ul>")

    macos = ("<h4>Server setup (run once)</h4>"
             "<p>Use SSH (recommended) or a Personal Access Token — GitHub does not accept passwords. "
             "To create a PAT: GitHub → Settings → Developer settings → Personal access tokens → Fine-grained → "
             "set resource owner to <b>audit-forge</b>, select <b>mark-sentinel</b> repo, set Contents to <b>Read-only</b>.</p>"
             "<pre><code># Option A — SSH (recommended)\n"
             "sudo git clone git@github.com:audit-forge/mark-sentinel.git /opt/sentinel\n\n"
             "# Option B — Personal Access Token (use credential helper; avoids token in URL)\n"
             "git config --global credential.helper store\n"
             "sudo git clone https://github.com/audit-forge/mark-sentinel.git /opt/sentinel\n"
             "# Git will prompt for username + PAT on first clone; credential.helper stores it\n\n"
             "# Check out the active branch (git clones the default branch — switch to get latest)\n"
             "cd /opt/sentinel && sudo git checkout main\n\n"
             "# Create a virtual environment (required — macOS blocks pip3 on system Python)\n"
             "python3 -m venv /opt/sentinel/venv\n"
             "/opt/sentinel/venv/bin/pip install -r /opt/sentinel/requirements.txt</code></pre>"
             "<h4>Start the server</h4>"
             "<pre><code># Create a symlink so logs appear in /var/log (run once)\n"
             "sudo ln -sf /tmp/sentinel-server.log /var/log/sentinel-server.log\n\n"
             "# Run in background (terminal stays free, survives terminal close)\n"
             "nohup /opt/sentinel/venv/bin/python /opt/sentinel/server.py --no-browser > /tmp/sentinel-server.log 2>&1 &\n\n"
             "# Dashboard:      http://localhost:7331\n"
             "# Command Center: http://localhost:7331/command\n"
             "# Academy:        http://localhost:7331/academy\n\n"
             "# View logs\n"
             "cat /var/log/sentinel-server.log\n\n"
             "# Stop the server\n"
             "pkill -f server.py</code></pre>"
             "<p><b>Note:</b> /tmp is cleared on reboot. The symlink in /var/log will dangle until the server is started again — this is harmless.</p>"
             "<h4>Agent install</h4>"
             "<p>Run on each Mac you want to monitor (server must be running first):</p>"
             "<pre><code>curl -s http://SERVER_IP:7331/bundle.tar.gz | tar -xz -C /tmp\n"
             "sudo bash /tmp/sentinel/install.sh --server http://SERVER_IP:7331 --token YOUR_TOKEN</code></pre>"
             "<h4>Service management</h4>"
             "<pre><code>sudo launchctl list | grep sentinel     # check status\n"
             "sudo launchctl stop io.riskraven.arckon-agent\n"
             "sudo launchctl start io.riskraven.arckon-agent\n"
             "# Logs: /var/log/sentinel-agent.log</code></pre>")

    windows = ("<h4>Server setup (run once — PowerShell as Administrator)</h4>"
               "<p>Use SSH (recommended) or a Personal Access Token — GitHub does not accept passwords. "
               "To create a PAT: GitHub → Settings → Developer settings → Personal access tokens → Fine-grained → "
               "set resource owner to <b>audit-forge</b>, select <b>mark-sentinel</b> repo, set Contents to <b>Read-only</b>.</p>"
               "<pre><code># Option A — SSH (recommended)\n"
               "git clone git@github.com:audit-forge/mark-sentinel.git C:\\Sentinel\n\n"
               "# Option B — Personal Access Token (use credential helper; avoids token in URL)\n"
               "git config --global credential.helper manager\n"
               "git clone https://github.com/audit-forge/mark-sentinel.git C:\\Sentinel\n"
               "# Windows Credential Manager will prompt once and store the PAT securely\n\n"
               "# Check out the active branch (git clones the default branch — switch to get latest)\n"
               "cd C:\\Sentinel; git checkout main\n\n"
               "# Create a virtual environment\n"
               "python -m venv C:\\Sentinel\\venv\n"
               "C:\\Sentinel\\venv\\Scripts\\pip install -r C:\\Sentinel\\requirements.txt</code></pre>"
               "<h4>Start the server</h4>"
               "<pre><code># Run in background (PowerShell — terminal stays free)\n"
               "Start-Process -NoNewWindow -FilePath C:\\Sentinel\\venv\\Scripts\\python `\n"
               "  -ArgumentList 'C:\\Sentinel\\server.py --no-browser' `\n"
               "  -RedirectStandardOutput C:\\Sentinel\\server.log `\n"
               "  -RedirectStandardError C:\\Sentinel\\server.log\n\n"
               "# Dashboard:      http://localhost:7331\n"
               "# Command Center: http://localhost:7331/command\n"
               "# Academy:        http://localhost:7331/academy\n\n"
               "# Stop the server\n"
               "Stop-Process -Name python</code></pre>"
               "<h4>Open the firewall (run once)</h4>"
               "<p>Windows Firewall blocks inbound connections by default. Run this once so agents and "
               "LAN browsers can reach the dashboard on port 7331:</p>"
              "<pre><code>New-NetFirewallRule -DisplayName \"Arckon Dashboard\" `\n"
              "  -Direction Inbound -Protocol TCP -LocalPort 7331 -Action Allow</code></pre>"
              "<p>Verify the rule was created: <code>Get-NetFirewallRule -DisplayName \"Arckon Dashboard\"</code></p>"
               "<h4>Agent install</h4>"
               "<p>Run in PowerShell as Administrator on each Windows machine to monitor:</p>"
               "<pre><code>Invoke-WebRequest http://SERVER_IP:7331/bundle.tar.gz -OutFile \"$env:TEMP\\sentinel.tar.gz\"\n"
               "tar -xz -f \"$env:TEMP\\sentinel.tar.gz\" -C \"$env:TEMP\"\n"
               "Set-Location \"$env:TEMP\\sentinel\"\n"
               ".\\install.ps1 -Server http://SERVER_IP:7331 -Token YOUR_TOKEN</code></pre>"
               "<h4>Service management</h4>"
               "<pre><code>Get-Service ArckonAgent           # check status\n"
               "Restart-Service ArckonAgent\n"
               "# Logs: C:\\ProgramData\\Arckon\\arckon-agent.log</code></pre>"
               "<p>For best results install NSSM first (https://nssm.cc). The installer falls back to sc.exe if NSSM is not found.</p>")

    linux = ("<h4>Server setup (run once)</h4>"
             "<p>Use SSH (recommended) or a Personal Access Token — GitHub does not accept passwords. "
             "To create a PAT: GitHub → Settings → Developer settings → Personal access tokens → Fine-grained → "
             "set resource owner to <b>audit-forge</b>, select <b>mark-sentinel</b> repo, set Contents to <b>Read-only</b>.</p>"
             "<pre><code># Option A — SSH (recommended)\n"
             "sudo git clone git@github.com:audit-forge/mark-sentinel.git /opt/sentinel\n\n"
             "# Option B — Personal Access Token (use credential helper; avoids token in URL)\n"
             "git config --global credential.helper store\n"
             "sudo git clone https://github.com/audit-forge/mark-sentinel.git /opt/sentinel\n"
             "# Git will prompt for username + PAT on first clone; credential.helper stores it\n\n"
             "# Check out the active branch (git clones the default branch — switch to get latest)\n"
             "cd /opt/sentinel && sudo git checkout main\n\n"
             "# Create a virtual environment (required on systems with externally-managed Python)\n"
             "python3 -m venv /opt/sentinel/venv\n"
             "/opt/sentinel/venv/bin/pip install -r /opt/sentinel/requirements.txt</code></pre>"
             "<h4>Start the server</h4>"
             "<pre><code># Create a symlink so logs appear in /var/log (run once)\n"
             "sudo ln -sf /tmp/sentinel-server.log /var/log/sentinel-server.log\n\n"
             "# Run in background (terminal stays free, survives terminal close)\n"
             "nohup /opt/sentinel/venv/bin/python /opt/sentinel/server.py --no-browser > /tmp/sentinel-server.log 2>&1 &\n\n"
             "# Dashboard:      http://localhost:7331\n"
             "# Command Center: http://localhost:7331/command\n"
             "# Academy:        http://localhost:7331/academy\n\n"
             "# View logs\n"
             "cat /var/log/sentinel-server.log\n\n"
             "# Stop the server\n"
             "pkill -f server.py</code></pre>"
             "<h4>Agent install</h4>"
             "<p>Run on each Linux machine to monitor (server must be running first):</p>"
             "<pre><code>curl -s http://SERVER_IP:7331/bundle.tar.gz | tar -xz -C /tmp\n"
             "sudo bash /tmp/sentinel/install.sh --server http://SERVER_IP:7331 --token YOUR_TOKEN\n"
             "# Installs to: /opt/sentinel/ | Config: /etc/arckon/agent_config.json</code></pre>"
             "<h4>Service management</h4>"
             "<pre><code>sudo systemctl status sentinel-agent\n"
             "sudo systemctl restart sentinel-agent\n"
             "sudo journalctl -u sentinel-agent -f    # live logs</code></pre>")

    docker = (
        "<p>Use Docker to run the Arckon agent (or server) in an isolated container — "
        "no Python install required on the host.</p>"
        "<h4>Prerequisites</h4>"
        "<ul>"
        "<li>Docker Engine 20.10+ (or Docker Desktop)</li>"
        "<li>The Sentinel source repo cloned on the build machine</li>"
        "</ul>"
        "<h4>Create Dockerfile.agent</h4>"
        "<p>Create this file in the project root (next to the existing <code>Dockerfile</code>):</p>"
        "<pre><code>FROM python:3.12-slim\n\n"
        "WORKDIR /app\n"
        "ENV PYTHONUNBUFFERED=1\n\n"
        "RUN groupadd -r sentinel &amp;&amp; useradd -r -g sentinel -m sentinel\n\n"
        "COPY requirements.txt ./\n"
        "RUN pip install --no-cache-dir -r requirements.txt\n\n"
        "COPY . .\n"
        "RUN chown -R sentinel:sentinel /app\n\n"
        "USER sentinel\n\n"
        "CMD [\"python\", \"agent.py\", \"--daemon\"]</code></pre>"
        "<h4>Build and run the agent</h4>"
        "<pre><code># Build\n"
        "docker build -f Dockerfile.agent -t sentinel-agent .\n\n"
        "# Run — pass server URL and token via environment variables\n"
        "docker run -d \\\n"
        "  --name sentinel-agent \\\n"
        "  --hostname my-container-name \\\n"
        "  --restart unless-stopped \\\n"
        "  -e SENTINEL_SERVER=http://SERVER_IP:7331 \\\n"
        "  -e SENTINEL_AGENT_TOKEN=your-token-here \\\n"
        "  sentinel-agent\n\n"
        "# View logs\n"
        "docker logs -f sentinel-agent\n\n"
        "# Stop\n"
        "docker stop sentinel-agent</code></pre>"
        "<p><b>Note:</b> The container hostname becomes the device name in the Command Center. "
        "Set <code>--hostname</code> to something meaningful. "
        "The agent scans the container filesystem; mount host paths with <code>-v</code> if you need host scanning.</p>"
        "<h4>Docker Compose (server + agent on the same host)</h4>"
        "<pre><code>services:\n"
        "  server:\n"
        "    build: .\n"
        "    ports:\n"
        "      - \"7331:7331\"\n"
        "    volumes:\n"
        "      - sentinel-data:/app/output\n\n"
        "  agent:\n"
        "    build:\n"
        "      context: .\n"
        "      dockerfile: Dockerfile.agent\n"
        "    environment:\n"
        "      SENTINEL_SERVER: http://server:7331\n"
        "      SENTINEL_AGENT_TOKEN: ${SENTINEL_AGENT_TOKEN}\n"
        "    depends_on:\n"
        "      - server\n\n"
        "volumes:\n"
        "  sentinel-data:</code></pre>"
        "<pre><code># Start both\n"
        "SENTINEL_AGENT_TOKEN=your-token docker compose up -d\n\n"
        "# Dashboard: http://localhost:7331\n"
        "# Command Center: http://localhost:7331/command</code></pre>"
        "<h4>Environment variables</h4>"
        "<ul>"
        "<li><b>SENTINEL_SERVER</b> — URL of the Arckon server (required)</li>"
        "<li><b>SENTINEL_AGENT_TOKEN</b> — auth token (must match server's <code>agent_token.txt</code>)</li>"
        "</ul>"
    )

    first_scan = ("<ol>"
                  "<li>Open http://localhost:7331 in your browser</li>"
                  "<li>Click \"Run Scan\" — demo scan runs in ~10 seconds</li>"
                  "<li>View findings by severity in the dashboard</li>"
                  "<li>Click any finding to expand remediation steps</li>"
                  "<li>For fleet: open the Command Center from the top nav link</li>"
                  "</ol>")

    profiles = (
        "<p>Arckon ships with several built-in profiles to tailor checks for different environments.</p>"
        "<table class=\"sev-table\">"
        "<tr><th>default</th><td>General-purpose AI security checks. Good starting point for any organization.</td></tr>"
        "<tr><th>fedramp</th><td>Controls mapped to NIST 800-53 for U.S. federal cloud deployments.</td></tr>"
        "<tr><th>cmmc</th><td>Controlled environment mapping for DoD supply chain (CMMC Level 2).</td></tr>"
        "<tr><th>financial</th><td>Full suite mapped to NIST AI RMF 1.0, SR 11-7, and SR 26-2. For banks and financial institutions.</td></tr>"
        "<tr><th>smb</th><td>Lightweight checks in plain language for small/medium businesses with no compliance team.</td></tr>"
        "</table>"

        "<h3>Scan All and Profile Checkboxes</h3>"
        "<p>The profile checkboxes on the Command Center toolbar drive two things at once: "
        "which devices appear in the executive report <i>and</i> which profile the <b>Scan All</b> button uses.</p>"
        "<table class=\"sev-table\">"
        "<tr><th>No boxes checked</th><td>Scan All sends <code>scan_now</code> — each agent uses whatever profile "
        "it was configured with (its saved default). Most devices will scan with the default profile.</td></tr>"
        "<tr><th>One box checked (e.g. FedRAMP)</th><td>Scan All sends <code>scan_profile:fedramp</code> to every "
        "device. All devices run a FedRAMP scan regardless of their saved default.</td></tr>"
        "<tr><th>Multiple boxes checked</th><td>Each device gets one scan command per checked profile. A device "
        "receiving FedRAMP + CMMC will run two scans back-to-back as the agent polls (every 5 minutes). "
        "Both results appear under their respective profiles in the exec report.</td></tr>"
        "</table>"
        "<p><b>Stagger options</b> prevent all agents from hitting the network simultaneously:</p>"
        "<table class=\"sev-table\">"
        "<tr><th>Normal (25 / 30s)</th><td>Dispatch 25 devices, wait 30 seconds, repeat. Default for most fleets.</td></tr>"
        "<tr><th>Slow (10 / 60s)</th><td>10 devices per minute. Use for large fleets on shared or constrained networks.</td></tr>"
        "<tr><th>Instant</th><td>All devices queued at once. Only use for small fleets or lab environments.</td></tr>"
        "</table>"

        "<h3>Changing an Agent's Default Profile</h3>"
        "<p>Each agent has a saved default profile in its config file. This is the profile used when "
        "<b>no override is sent</b> (i.e., when Scan All has no boxes checked, or when the agent runs its "
        "automatic scheduled scan). To change it permanently, edit the config file on the device and restart the agent.</p>"

        "<h4>Linux</h4>"
        "<pre><code>sudo nano /etc/arckon/agent_config.json</code></pre>"

        "<h4>macOS</h4>"
        "<pre><code>sudo nano /opt/arckon/agent_config.json</code></pre>"

        "<h4>Windows (PowerShell as Administrator)</h4>"
        "<pre><code>notepad C:\\ProgramData\\Arckon\\agent_config.json</code></pre>"

        "<p>The file looks like this — change the <code>\"profile\"</code> value to one of the slugs in the table above:</p>"
        "<pre><code>{\n"
        "  \"server\": \"http://SERVER_IP:7331\",\n"
        "  \"token\": \"YOUR_TOKEN\",\n"
        "  \"target\": \"/\",\n"
        "  \"profile\": \"fedramp\",\n"
        "  \"interval\": 7200\n"
        "}</code></pre>"

        "<p>Valid values for <code>\"profile\"</code>: "
        "<code>default</code>, <code>fedramp</code>, <code>cmmc</code>, <code>financial</code>, <code>smb</code></p>"

        "<p>After saving, restart the agent:</p>"
        "<pre><code># Linux\n"
        "sudo systemctl restart sentinel-agent\n\n"
        "# macOS\n"
        "sudo launchctl stop io.riskraven.arckon-agent &amp;&amp; sudo launchctl start io.riskraven.arckon-agent\n\n"
        "# Windows (PowerShell as Administrator)\n"
        "Restart-Service ArckonAgent</code></pre>"

        "<p><b>Tip:</b> You can also push a profile change to individual devices without editing files — "
        "use the <b>Scan ▾</b> dropdown on a device row in the Command Center and select a profile. "
        "That queues a one-time override scan. To make a profile permanent, edit the config file as above.</p>"
    )

    severity = ("<table class=\"sev-table\">"
                "<tr><th>CRITICAL</th><td>system is actively exposed; fix immediately</td></tr>"
                "<tr><th>HIGH</th><td>significant risk; fix within 24 hours</td></tr>"
                "<tr><th>MEDIUM</th><td>moderate risk; fix within 7 days</td></tr>"
                "<tr><th>LOW</th><td>best practice; fix in next sprint</td></tr>"
                "</table>")

    status = ("<ul>"
              "<li><b>FAIL</b> — check did not pass; remediation required</li>"
              "<li><b>WARN</b> — partial compliance or configuration gap</li>"
              "<li><b>PASS</b> — check passed</li>"
              "<li><b>SKIP</b> — check not applicable to this environment</li>"
              "</ul>")

    tabs = ("<ul>"
            "<li><b>Findings</b> — all checks grouped by severity</li>"
            "<li><b>Remediation</b> — only failed/warned checks with fix steps</li>"
            "<li><b>Heatmap</b> — visual risk matrix by category</li>"
            "<li><b>Timeline</b> — historical scan trend (fleet mode)</li>"
            "</ul>")

    command_center = ("<p>The Command Center shows all connected devices in one view.</p>"
                       "<ul>"
                       "<li>Devices appear automatically within 5 minutes of agent install</li>"
                       "<li>Click any device row to load its full dashboard inline</li>"
                       "<li>\"Scan Now\" button queues an immediate scan on that device</li>"
                       "<li>\"Full Report\" opens the device dashboard in a new tab</li>"
                       "<li>Network Discovery scans the local subnet for AI services</li>"
                       "<li>Device list auto-refreshes every 60 seconds without a page reload</li>"
                       "</ul>"
                       "<h4>Command examples</h4>"
                       "<pre><code># Generate a JSON report for compliance review\n"
                       "python3 audit.py --mode config --profile financial --output json --out-file pnc_audit\n\n"
                       "# Scan a large enterprise repository (increase file limit)\n"
                       "python3 audit.py --mode config --profile financial --max-files 5000 --output plain\n\n"
                       "# Compare two previous scans (before/after remediation)\n"
                       "python3 audit.py --compare before.json after.json\n\n"
                       "# Run financial profile (NIST AI RMF + SR 26-2)\n"
                       "python3 audit.py --mode config --profile financial --output plain\n"
                       "</code></pre>")

    agent_registry = (
        "<p>The <b>Agent Registry</b> is the central place to track every AI agent, model, "
        "tool, and service that Arckon discovers across your environment. Each registry entry "
        "shows what the asset is, who it belongs to, how it is authorized, and when it was last reviewed.</p>"

        "<h3>Review Dates and the Needs Attention Filter</h3>"
        "<p>Every registry entry has a <b>Review Date</b> field. This is the date a human owner or reviewer "
        "last confirmed that the entry is still accurate, still authorized, and still compliant with your policies.</p>"
        "<ul>"
        "<li>Open the registry and click the calendar icon on any row to set or update the review date.</li>"
        "<li>Clicking <b>Clear Review</b> removes the date and flags the entry for re-review.</li>"
        "<li>Use the <b>Needs Attention</b> checkbox at the top of the page to show only entries that are missing a review date or whose review is overdue.</li>"
        "<li>The review status is computed in your browser's local timezone, so the same UTC timestamp displays consistently for every viewer.</li>"
        "</ul>"

        "<h3>Assignment and Ownership</h3>"
        "<p>Registry entries can be assigned to a user or team. When you change an assignment, or clear an existing one, "
        "the change is recorded in the audit log so you can prove who owned an asset at any point in time.</p>"
        "<ul>"
        "<li>Click <b>Assign</b> on a registry row and choose the responsible party.</li>"
        "<li>Click <b>Unassign</b> to remove ownership. The previous owner remains in the audit history.</li>"
        "<li>Reassigning an entry does not delete prior audit records; the history stays scoped to the device or entry it belongs to.</li>"
        "</ul>"

        "<h3>Audit Trail</h3>"
        "<p>The registry records the following events automatically:</p>"
        "<ul>"
        "<li>Review date set, updated, or cleared</li>"
        "<li>Owner assignment, unassignment, or reassignment</li>"
        "<li>Entry creation from discovery or manual import</li>"
        "</ul>"
        "<p>You can inspect the audit history from the dashboard or export it for compliance reviews. "
        "Each event includes the user who performed the action and a UTC timestamp.</p>"

        "<h3>Mixed-Version Compatibility</h3>"
        "<p>Agents in the field may run slightly different versions during a fleet rollout. The registry accepts payloads "
        "from older and newer agent versions and stores them without losing fields that the server does not yet recognize. "
        "This lets you upgrade gradually while keeping the registry complete.</p>"
    )

    tenant_isolation = (
        "<p>Arckon is designed for multi-tenant deployments. In v1.3.0 and later, the server is bound to exactly one customer "
        "per container instance and refuses to serve requests for any other tenant. This prevents accidental cross-tenant data exposure.</p>"

        "<h3>How Tenant Binding Works</h3>"
        "<ul>"
        "<li>Each container is started with <code>SENTINEL_CUSTOMER_ID</code> set to a specific tenant ID such as <code>opco</code>, <code>pix</code>, or <code>mfdynamicsllc</code>.</li>"
        "<li>The server opens only the tenant's own database at <code>/app/data/agents.db</code>; no shared top-level database is used.</li>"
        "<li>Dashboard authentication checks that the logged-in user's <code>customer_id</code> matches the container's binding.</li>"
        "<li>Cloud-ingest endpoints (cloud assets, eTMF events, model monitoring, data provenance) resolve only to the bound tenant's store.</li>"
        "</ul>"

        "<h3>What This Protects Against</h3>"
        "<ul>"
        "<li>A request accidentally carrying the wrong tenant token is rejected.</li>"
        "<li>An admin UI session for one tenant cannot switch to another tenant by changing a URL parameter.</li>"
        "<li>Background jobs such as scheduled scans operate only on the bound customer database.</li>"
        "</ul>"

        "<h3>Operational Limits</h3>"
        "<p>Tenant binding is enforced in code, not by physical separation. It protects against application-layer mistakes and "
        "misconfiguration, but it does not replace network segmentation, backup isolation, or separate infrastructure for tenants "
        "with strict regulatory requirements. If you need complete physical separation, run separate VM or Kubernetes instances per tenant.</p>"

        "<h3>Health Behavior</h3>"
        "<p>The <code>/health</code> endpoint returns HTTP 503 if the container is not properly bound to a customer and authenticated "
        "access would fail. Load balancers and monitoring probes should treat a sustained 503 as a configuration error rather than a healthy idle state.</p>"
    )

    mcp_security = (
        "<p><b>Model Context Protocol (MCP)</b> servers extend AI assistants by giving them access to files, APIs, databases, and other tools. "
        "Because an MCP server can read and write on behalf of an AI agent, Arckon treats MCP discovery and inventory as a security-critical feature.</p>"

        "<h3>MCP Discovery Cutoff</h3>"
        "<p>Starting in v1.3.0, Arckon no longer delivers MCP <i>discovery commands</i> to agents automatically and no longer ingests discovery "
        "reports into the registry until a safe assignment-bound protocol is in place. This is a deliberate hardening step: we can enumerate "
        "advertised MCP servers from the agent's environment without granting the server side the ability to probe or call those tools at runtime.</p>"
        "<ul>"
        "<li>Agents still report which MCP servers they have configured (advertised tools).</li>"
        "<li>The dashboard distinguishes <b>advertised tools</b> (what an MCP server claims to offer) from <b>runtime calls</b> (what the AI actually invoked).</li>"
        "<li>Probe-limited authentication results are shown separately from proof of access; a successful probe only means the endpoint responded, not that the agent has full control.</li>"
        "</ul>"

        "<h3>Process Privacy</h3>"
        "<p>Arckon no longer collects raw process command lines during MCP discovery. The server discards <code>process_info</code> at ingestion and "
        "scrubs any existing stored values when it starts up. This reduces the risk of capturing sensitive arguments such as API keys, tokens, or "
        "private paths that might appear in a process invocation.</p>"

        "<h3>What You See in the Dashboard</h3>"
        "<ul>"
        "<li><b>MCP Dashboard:</b> a summary of advertised MCP servers and their tool counts, with wording that clearly separates inventory from runtime activity.</li>"
        "<li><b>Reports and CSV exports:</b> the same wording conventions are used so compliance audiences do not misinterpret a discovery scan as an access audit.</li>"
        "</ul>"

        "<h3>Deployment Note</h3>"
        "<p>The cutoff applies to commands issued after v1.3.0 is deployed. Agents that received discovery commands before the upgrade may still execute "
        "those old commands until they are replaced or their command queue is cleared. After rollout, review the fleet for old agent versions and "
        "replace them to fully eliminate legacy discovery behavior.</p>"
    )

    customer_lifecycle = (
        "<p>The admin console manages the full lifecycle of a customer tenant: creation, activation, suspension, deletion, and permanent removal. "
        "v1.3.0 adds reservation and revocation controls so that a deleted tenant ID cannot be silently reused and residual access is revoked.</p>"

        "<h3>Deleting a Customer</h3>"
        "<p>When you delete a customer from the admin console, the customer ID is reserved. The tenant's data and secrets remain in place until you "
        "explicitly choose permanent deletion, but no new customer can be created with the same ID while the reservation exists.</p>"

        "<h3>Permanent Deletion</h3>"
        "<p>Permanent deletion is a one-way action that runs in a single transaction. It revokes:</p>"
        "<ul>"
        "<li>All device credentials issued to the tenant's agents</li>"
        "<li>All pending enrollment grants</li>"
        "<li>All active support sessions tied to the customer</li>"
        "</ul>"
        "<p>After permanent deletion, the customer ID stays reserved so it cannot be accidentally recreated with empty defaults.</p>"

        "<h3>Blocked Recreation</h3>"
        "<p>If any data directory, secret file, or enrollment artifact still exists for a reserved customer ID, creating a new customer with that ID "
        "is blocked. This prevents a new customer from inheriting leftover keys, databases, or device registrations from a previous tenant.</p>"

        "<h3>When to Use Each State</h3>"
        "<table class=\"sev-table\">"
        "<tr><th>Suspend</th><td>Temporarily disable access without deleting data. Useful for non-payment or investigation.</td></tr>"
        "<tr><th>Delete</th><td>Mark the tenant as removed, reserve the ID, keep data for retention or legal hold.</td></tr>"
        "<tr><th>Delete permanently</th><td>Irreversibly remove data, revoke credentials, and block ID reuse.</td></tr>"
        "</table>"
    )

    settings = (
        "<p>The <b>Settings</b> panel is at the bottom of the Command Center sidebar. "
        "Everything that needs a human decision after install is exposed here so you do not need a terminal.</p>"

        "<h3>Configuration</h3>"
        "<h4>1. Default Device Scan</h4>"
        "<ol>"
        "<li>Open the Command Center and click <b>Settings</b> in the sidebar.</li>"
        "<li>Find the <b>Default Device Scan</b> dropdown under Configuration.</li>"
        "<li>Choose the compliance profile that matches your environment (e.g., <b>Base Scan</b>, "
        "<b>Financial Services</b>, <b>FedRAMP / NIST 800-53</b>, <b>CMMC 2.0</b>, etc.).</li>"
        "<li>Click <b>Save</b>. The change applies to new agents, scheduled scans, and Scan All.</li>"
        "</ol>"

        "<h4>2. Scan Interval</h4>"
        "<ol>"
        "<li>In the same Configuration section, locate <b>Scan Interval</b>.</li>"
        "<li>Enter a value in seconds. Common values:</li>"
        "</ol>"
        "<table class=\"sev-table\">"
        "<tr><th>3600</th><td>Hourly — use during active remediation.</td></tr>"
        "<tr><th>86400</th><td>Daily — good default for ongoing monitoring.</td></tr>"
        "<tr><th>604800</th><td>Weekly — low-overhead monitoring for stable environments.</td></tr>"
        "</table>"
        "<p>Click <b>Save</b>. The new interval takes effect on the agent's next check-in.</p>"

        "<h4>3. Extra Subnets</h4>"
        "<ol>"
        "<li>Find the <b>Extra Subnets</b> field under Configuration.</li>"
        "<li>Enter additional CIDR ranges for Shadow AI discovery, separated by commas:<br>"
        "<code>192.168.50.0/24, 10.0.2.0/24</code></li>"
        "<li>Click <b>Save</b>. These ranges are included the next time you run Find Shadow AI.</li>"
        "</ol>"

        "<h3>Report Branding</h3>"
        "<ol>"
        "<li>In Settings, scroll to <b>Report Branding</b>.</li>"
        "<li>Enter your <b>Company Name</b> as you want it to appear on the EU AI Act Readiness Report.</li>"
        "<li>Enter a public <b>Logo URL</b> (PNG or SVG, ideally 160×40 px).</li>"
        "<li>Enter a <b>Report Footer</b> line such as <code>Prepared by Acme MSP · acme.com</code>.</li>"
        "<li>Click <b>Save Branding</b>.</li>"
        "<li>Click <b>Preview Report</b> to verify the branding before sharing with clients.</li>"
        "</ol>"

        "<h3>Alert Notifications</h3>"
        "<p>Arckon can notify your team when new CRITICAL findings, HIGH findings, or Shadow AI assets are detected. "
        "The dashboard writes the configuration to <code>data/alerts_config.json</code> automatically.</p>"

        "<h4>Slack alerts</h4>"
        "<ol>"
        "<li>In Slack, open your workspace and go to <b>Apps → Incoming Webhooks</b> (or visit <code>https://api.slack.com/apps</code>).</li>"
        "<li>Create an incoming webhook and copy the URL (looks like <code>https://hooks.slack.com/services/T.../B.../...</code>).</li>"
        "<li>In Arckon Settings → Alert Notifications, paste the URL into <b>Slack Webhook</b>.</li>"
        "<li>Click <b>Test</b> to confirm the message arrives in Slack.</li>"
        "<li>Click <b>Save Alert Settings</b>.</li>"
        "</ol>"

        "<h4>Microsoft Teams alerts</h4>"
        "<ol>"
        "<li>In Teams, open the target channel, click the <b>⋯</b> menu, and choose <b>Connectors</b>.</li>"
        "<li>Select <b>Incoming Webhook</b>, give it a name, and copy the URL.</li>"
        "<li>In Arckon Settings, paste the URL into <b>Teams Webhook</b>, then <b>Test</b> and <b>Save</b>.</li>"
        "</ol>"

        "<h4>Google Chat alerts</h4>"
        "<ol>"
        "<li>Open the Google Chat space, click the space name, then <b>Apps & integrations → Webhooks</b>.</li>"
        "<li>Click <b>Add webhook</b>, name it, and copy the URL.</li>"
        "<li>In Arckon Settings, paste the URL into <b>Google Chat Webhook</b>, then <b>Test</b> and <b>Save</b>.</li>"
        "</ol>"

        "<h4>Generic webhook alerts</h4>"
        "<ol>"
        "<li>Enter any HTTPS endpoint that accepts POST requests in the <b>Webhook URL</b> field.</li>"
        "<li>Click <b>Test</b> to send a sample payload.</li>"
        "<li>Click <b>Save Alert Settings</b>.</li>"
        "</ol>"

        "<h4>Email (SMTP) alerts</h4>"
        "<ol>"
        "<li>Enter your SMTP host (e.g., <code>smtp.gmail.com</code>) and port (usually <code>587</code>).</li>"
        "<li>Enter the SMTP username and password. For Gmail you must create an <b>App Password</b> at "
        "<code>myaccount.google.com/apppasswords</code> (Gmail account passwords do not work with SMTP).</li>"
        "<li>Enter the <b>From Address</b> and <b>Send Alerts To</b> address.</li>"
        "<li>Click <b>Test</b> to send a test email, then <b>Save Alert Settings</b>.</li>"
        "</ol>"

        "<h4>Trigger Events</h4>"
        "<ol>"
        "<li>Under <b>Alert when</b>, check the events you want notifications for:</li>"
        "</ol>"
        "<ul>"
        "<li><b>New CRITICAL finding</b> — fires whenever any device reports a CRITICAL result.</li>"
        "<li><b>New HIGH finding</b> — fires whenever any device reports a HIGH result.</li>"
        "<li><b>New Shadow AI asset</b> — fires when network discovery finds a new unmanaged AI service.</li>"
        "<li><b>Only alert on unapproved services</b> — suppresses Shadow AI alerts for assets you have already marked approved.</li>"
        "</ul>"
        "<p>Click <b>Save Alert Settings</b> after changing any trigger.</p>"

        "<h3>Desktop Shortcut</h3>"
        "<ol>"
        "<li>In Settings, click the <b>Desktop Shortcut</b> button in the top-right.</li>"
        "<li>Save the downloaded file to your desktop.</li>"
        "<li>Double-click it anytime to open the Command Center. Windows creates a <code>.url</code> file; "
        "macOS creates a <code>.webloc</code> file.</li>"
        "</ol>"
        "<p>The Windows installer creates this shortcut automatically during setup.</p>"

        "<h3>What Settings does NOT do</h3>"
        "<ul>"
        "<li>Server URL and authentication token — set at install time.</li>"
        "<li>Scan target directory — set at install time.</li>"
        "</ul>"
        "<p>If those need to change, re-run the installer or use the <b>Update</b> button on a device row.</p>"
    )

    alerts = (
        "<p>The recommended way to configure alerts is through the <b>Settings → Alert Notifications</b> panel. "
        "The dashboard saves your choices to <code>data/alerts_config.json</code> automatically.</p>"
        "<p>If you prefer to edit the file manually, it lives next to the server code and uses this schema:</p>"
        "<pre><code>{\n"
        "  \"slack_webhook\": \"https://hooks.slack.com/services/...\",\n"
        "  \"teams_webhook\": \"https://yourorg.webhook.office.com/...\",\n"
        "  \"gchat_webhook\": \"https://chat.googleapis.com/v1/spaces/...\",\n"
        "  \"webhook_url\": \"https://your-endpoint.com/alerts\",\n"
        "  \"email\": {\n"
        "    \"smtp_host\": \"smtp.gmail.com\",\n"
        "    \"smtp_port\": 587,\n"
        "    \"smtp_user\": \"you@gmail.com\",\n"
        "    \"smtp_pass\": \"app-password\",\n"
        "    \"from\": \"sentinel@yourdomain.com\",\n"
        "    \"to\": \"security-team@yourdomain.com\"\n"
        "  },\n"
        "  \"triggers\": {\n"
        "    \"new_critical\": true,\n"
        "    \"new_high\": true,\n"
        "    \"new_shadow_ai\": true,\n"
        "    \"alert_unapproved_only\": false\n"
        "  }\n"
        "}</code></pre>"
        "<p><b>Gmail users:</b> use an App Password from <code>myaccount.google.com/apppasswords</code>, not your normal password.</p>"
    )

    protected_files = (
        "<p><b>Protected Files Monitoring</b> detects when an AI tool (Claude, Cursor, Copilot, "
        "Ollama, Aider, etc.) accesses a file or directory you've designated as protected. "
        "It also monitors server access (SSH/RDP logins) correlated with AI processes. "
        "When an AI process touches a protected resource, an alert fires through your configured "
        "channels (Slack, Teams, email, webhook, PSA, etc.) and the event appears in the "
        "<b>Protected Files</b> dashboard tab.</p>"

        "<p>This feature is built to <b>FedRAMP</b> security controls including "
        "SC-13 (encryption at rest), AU-2 (tamper-evident audit log), SI-4 (system monitoring), "
        "AC-3 (access enforcement), and CM-6 (configuration management).</p>"

        "<h3>How It Works</h3>"
        "<ol>"
        "<li>You designate protected paths (files or directories) in the dashboard.</li>"
        "<li>The server pushes the protected-paths policy to each agent via the existing "
        "command poll (signed, authenticated).</li>"
        "<li>The agent starts a platform-specific collector that monitors file access at the "
        "OS level (see below).</li>"
        "<li>When an AI process accesses a protected path, the collector emits an event.</li>"
        "<li>The agent reports the event to the server, which stores it in a tamper-evident "
        "hash chain and fires an alert.</li>"
        "</ol>"

        "<h3>Platform Collectors</h3>"
        "<table style='width:100%;border-collapse:collapse;font-size:13px'>"
        "<tr style='background:#f3f4f6'>"
        "<th style='padding:8px;text-align:left;border:1px solid #e5e7eb'>Platform</th>"
        "<th style='padding:8px;text-align:left;border:1px solid #e5e7eb'>Mechanism</th>"
        "<th style='padding:8px;text-align:left;border:1px solid #e5e7eb'>Requirement</th>"
        "</tr>"
        "<tr><td style='padding:8px;border:1px solid #e5e7eb'><b>macOS</b></td>"
        "<td style='padding:8px;border:1px solid #e5e7eb'>Endpoint Security framework (kernel-level, signed Swift helper)</td>"
        "<td style='padding:8px;border:1px solid #e5e7eb'>ArckonESCollector.app installed + Full Disk Access + root LaunchDaemon</td></tr>"
        "<tr><td style='padding:8px;border:1px solid #e5e7eb'><b>Linux</b></td>"
        "<td style='padding:8px;border:1px solid #e5e7eb'>auditd rules + ausearch parsing + /var/log/auth.log</td>"
        "<td style='padding:8px;border:1px solid #e5e7eb'>auditd installed, agent running as root</td></tr>"
        "<tr><td style='padding:8px;border:1px solid #e5e7eb'><b>Windows</b></td>"
        "<td style='padding:8px;border:1px solid #e5e7eb'>Event Log (4663 file access, 4624 login) + auditpol</td>"
        "<td style='padding:8px;border:1px solid #e5e7eb'>Agent running with admin privileges</td></tr>"
        "</table>"

        "<h3>Setting Up Protected Files — Complete Walkthrough</h3>"

        "<p>This section walks through everything you need to do to start using Protected "
        "Files monitoring, from adding your first protected path to reviewing alerts. "
        "No technical background is required — each step explains what to do and why.</p>"

        "<h4>What you'll need first</h4>"
        "<ul>"
        "<li>The <b>Arckon agent</b> installed on at least one device (macOS, Linux, or Windows)</li>"
        "<li>On macOS: the <b>ES Collector</b> installed (see the macOS section above for MDM or manual install)</li>"
        "<li>On Linux: <b>auditd</b> installed (the agent installer does this automatically)</li>"
        "<li>On Windows: nothing extra — the agent runs as admin and Event Log access is automatic</li>"
        "<li>Access to the <b>Arckon dashboard</b> at your server URL</li>"
        "</ul>"
        "<p>If the prerequisites aren't met on a device, the agent will still work for all "
        "other Arckon features — Protected Files monitoring just won't be active on that "
        "specific device until the prerequisites are in place.</p>"

        "<h4>Step 1: Open the Protected Files page</h4>"
        "<ol>"
        "<li>Log in to the Arckon dashboard</li>"
        "<li>In the left sidebar, scroll to the <b>Security</b> section</li>"
        "<li>Click <b>Protected Files</b> (the lock icon)</li>"
        "<li>You'll see four cards at the top: <b>Protected Paths</b>, <b>Access Events</b>, "
        "<b>Unreviewed</b>, and <b>Chain Integrity</b> — all showing zero or ✓ initially</li>"
        "</ol>"

        "<h4>Step 2: Add your first protected path</h4>"
        "<p>A <b>protected path</b> is a file or directory that you want to monitor. When "
        "an AI tool (like Claude, Cursor, Copilot, or Ollama) accesses it, Arckon records "
        "the event and can send you an alert.</p>"
        "<ol>"
        "<li>Click the <b>+ Add Path</b> button (top right of the Protected Paths panel)</li>"
        "<li>A form appears with four fields:</li>"
        "</ol>"

        "<table style='width:100%;border-collapse:collapse;font-size:12px;margin:10px 0'>"
        "<tr style='background:#f3f4f6'>"
        "<th style='padding:8px;text-align:left;border:1px solid #e5e7eb'>Field</th>"
        "<th style='padding:8px;text-align:left;border:1px solid #e5e7eb'>What to enter</th>"
        "<th style='padding:8px;text-align:left;border:1px solid #e5e7eb'>Example</th>"
        "</tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>Path</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>The absolute path of the file or directory to protect. Must start with <code>/</code> (macOS/Linux) or a drive letter (Windows). Relative paths like <code>./secrets</code> are not accepted.</td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'><code>/etc/secrets</code><br><code>/Users/keith/.ssh</code><br><code>C:\\\\Company\\\\Payroll</code></td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>Device</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Which device(s) to monitor this path on. Choose a specific device from the dropdown, or select <b>All devices</b> to apply the policy to every device in your fleet.</td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>All devices<br>or<br>Keiths-MacBook-Pro</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>Actions</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Which file operations to monitor. <b>Read, Write, Open</b> (default) catches everything. Choose <b>Read only</b> if you only care about AI tools reading sensitive files. Choose <b>Write only</b> if you only care about AI tools modifying files.</td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Read, Write, Open (recommended)</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>Recursive</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>If checked (default), monitors all files inside the directory and its subdirectories. If unchecked, only monitors the exact path you entered. <b>Leave this checked</b> for directories — you usually want to protect everything inside them.</td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>✅ Checked (for directories)<br>⬜ Unchecked (for single files)</td></tr>"
        "</table>"

        "<ol start='3'>"
        "<li>Click <b>Add</b></li>"
        "</ol>"
        "<p>The path is now protected. The server automatically pushes the policy to the "
        "agent(s) — they receive it within <b>15 seconds</b> on their next command poll. "
        "You'll see the path appear in the Protected Paths list, and the count on the "
        "<b>Protected Paths</b> card will update.</p>"

        "<h4>Real-world examples — what to protect</h4>"

        "<p><b>Example 1: Protect SSH keys on all Macs</b></p>"
        "<p>SSH private keys are highly sensitive — if an AI tool reads them, it could "
        "exfiltrate them or use them to access your servers. To protect them:</p>"
        "<ul>"
        "<li>Path: <code>/Users</code> with Recursive checked</li>"
        "<li>Device: All devices</li>"
        "<li>Actions: Read, Write, Open</li>"
        "</ul>"
        "<p><i>Note:</i> This will monitor all files under <code>/Users</code>, which may "
        "generate many events. For a more targeted approach, protect specific user "
        "directories: <code>/Users/keith/.ssh</code>, <code>/Users/jane/.ssh</code>, etc.</p>"

        "<p><b>Example 2: Protect a company secrets directory on Linux servers</b></p>"
        "<ul>"
        "<li>Path: <code>/opt/company/secrets</code> with Recursive checked</li>"
        "<li>Device: your Linux server's hostname</li>"
        "<li>Actions: Read, Write, Open</li>"
        "</ul>"

        "<p><b>Example 3: Protect a Windows payroll folder</b></p>"
        "<ul>"
        "<li>Path: <code>C:\\\\Company\\\\Payroll</code> with Recursive checked</li>"
        "<li>Device: your Windows device's hostname</li>"
        "<li>Actions: Read, Write, Open</li>"
        "</ul>"

        "<p><b>Example 4: Detect when an AI tool modifies configuration files</b></p>"
        "<p>If you're concerned about an AI tool changing your system configuration:</p>"
        "<ul>"
        "<li>Path: <code>/etc</code> with Recursive checked</li>"
        "<li>Device: All devices</li>"
        "<li>Actions: <b>Write only</b> (only alerts when an AI tool writes/changes a file)</li>"
        "</ul>"

        "<p><b>Example 5: Monitor server logins by AI tools</b></p>"
        "<p>Server login events (SSH on macOS/Linux, RDP on Windows) are automatically "
        "monitored when you add any protected path — you don't need to add a special "
        "\"login\" path. When an AI process initiates an SSH or RDP login, it appears in "
        "the Access Events list with the action <code>login</code>.</p>"

        "<h4>Step 3: Configure alert notifications (so you get told)</h4>"
        "<p>By default, Protected Files events are recorded in the dashboard but <b>no "
        "notifications are sent</b> until you configure at least one alert channel. "
        "To get alerted when an AI tool accesses a protected file:</p>"
        "<ol>"
        "<li>In the left sidebar, click <b>Settings</b> (the gear icon)</li>"
        "<li>Scroll to the <b>Alerts &amp; Notifications</b> section</li>"
        "<li>Configure at least one channel — here are the options:</li>"
        "</ol>"

        "<table style='width:100%;border-collapse:collapse;font-size:12px;margin:10px 0'>"
        "<tr style='background:#f3f4f6'>"
        "<th style='padding:8px;text-align:left;border:1px solid #e5e7eb'>Channel</th>"
        "<th style='padding:8px;text-align:left;border:1px solid #e5e7eb'>How to set up</th>"
        "<th style='padding:8px;text-align:left;border:1px solid #e5e7eb'>Best for</th>"
        "</tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>Slack</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Paste your Slack webhook URL (<code>https://hooks.slack.com/services/...</code>). Create one at Slack → your channel → Integrations → Incoming Webhooks.</td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Teams using Slack for real-time alerts</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>Microsoft Teams</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Paste your Teams webhook URL. Create one at Teams → your channel → Connectors → Incoming Webhook.</td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Teams using Microsoft Teams</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>Google Chat</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Paste your Google Chat webhook URL. Create one in Google Chat → your space → Apps &amp; integrations → Webhooks.</td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Teams using Google Workspace</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>Email</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Enter SMTP server, port, username, password, from address, and to address. Use port 587 with TLS (recommended) or port 465 with SSL.</td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Email-based alerting, compliance archives</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>Webhook</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Paste any HTTPS webhook URL. Arckon sends a JSON POST with the event details. Use this to integrate with custom systems.</td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Custom integrations, SOAR platforms</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>PSA / Ticketing</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Configure ConnectWise, Autotask, HaloPSA, or Jira. Auto-creates a ticket when an AI tool accesses a protected file.</td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>MSPs, IT ticketing workflows</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>Notion</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Configure a Notion integration token and database. Creates a Notion page per event.</td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Documentation, audit trail in Notion</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>SIEM</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Configure Splunk, Microsoft Sentinel, Elastic, QRadar, or Exabeam. Forwards events to your SIEM.</td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Enterprise security teams, compliance</td></tr>"
        "</table>"

        "<ol start='4'>"
        "<li>After configuring a channel, click <b>Test</b> to send a test alert and verify it works</li>"
        "<li>Click <b>Save</b></li>"
        "</ol>"

        "<p>The <b>AI accessed protected file</b> alert trigger is <b>enabled by default</b> — "
        "you don't need to toggle anything extra. As soon as a channel is configured, "
        "alerts will fire when an AI tool accesses a protected path.</p>"

        "<p><b>How alert deduplication works:</b> Alerts are deduplicated per "
        "(device, path, AI process) with a <b>24-hour cooldown</b>. This means if Claude "
        "reads <code>/etc/secrets</code> 50 times in an hour, you get <b>one</b> alert, "
        "not 50. If Cursor then writes to <code>/etc/secrets</code>, that's a different "
        "(process, action) so you get a second alert. This prevents alert fatigue while "
        "still catching every distinct access pattern.</p>"

        "<h4>Step 4: Review access events</h4>"
        "<p>When an AI tool accesses a protected file, the event appears in the "
        "<b>Access Events</b> panel on the Protected Files page. Here's how to read it:</p>"

        "<p>Each event card shows:</p>"
        "<ul>"
        "<li><b>Action badge</b> (colored, left side) — <span style='color:#CA8A04'>READ</span> (yellow), "
        "<span style='color:#DC2626'>WRITE</span> (red), <span style='color:#4F46E5'>OPEN</span> (indigo), "
        "RENAME, UNLINK, or <span style='color:#4F46E5'>LOGIN</span></li>"
        "<li><b>Process</b> — the AI tool that triggered the event (e.g. <code>claude</code>, "
        "<code>cursor</code>, <code>ollama</code>, <code>copilot</code>)</li>"
        "<li><b>PID</b> — the process ID (for troubleshooting — you can look up the exact process)</li>"
        "<li><b>Path</b> — the protected file that was accessed (monospace font)</li>"
        "<li><b>Device</b> — which endpoint the access occurred on</li>"
        "<li><b>Platform</b> — macOS, Linux, or Windows</li>"
        "<li><b>Source</b> — which collector detected it (<code>esf</code> = macOS Endpoint Security, "
        "<code>auditd</code> = Linux audit, <code>etw</code> = Windows Event Log)</li>"
        "<li><b>Timestamp</b> — when the access occurred (date + time)</li>"
        "</ul>"

        "<p><b>To mark an event as reviewed:</b></p>"
        "<ol>"
        "<li>Click the <b>Review</b> button on the event card</li>"
        "<li>The event fades to 55% opacity and the button changes to \"Reviewed\"</li>"
        "<li>The unreviewed count badge on the sidebar decreases</li>"
        "</ol>"

        "<p><b>To mark all events as reviewed at once:</b></p>"
        "<ol>"
        "<li>Click the <b>Mark all reviewed</b> button at the top of the Access Events panel</li>"
        "<li>All events are marked as reviewed and the sidebar badge disappears</li>"
        "</ol>"

        "<p><b>Filtering events:</b> The Access Events panel shows the 100 most recent events. "
        "To see events for a specific device, use the API endpoint "
        "<code>/api/access-events?device=DEVICE_ID</code> or filter by unreviewed only with "
        "<code>/api/access-events?unreviewed=1</code>.</p>"

        "<h4>Step 5: Check the Chain Integrity indicator</h4>"
        "<p>The <b>Chain Integrity</b> card (top right) shows <b>✓</b> (green) when the "
        "access event log is intact, or <b>⚠</b> (red) if tampering is detected.</p>"
        "<p>All access events are stored in a <b>SHA-256 hash chain</b> — each event's hash "
        "includes the previous event's hash. This means if someone modifies any event in the "
        "database (e.g. trying to delete evidence of an AI tool accessing a file), the chain "
        "breaks for all subsequent events and the indicator turns red.</p>"
        "<p>If you ever see a red ⚠, it means the event log has been tampered with — contact "
        "your security team immediately and investigate who had access to the database.</p>"

        "<h4>Step 6: Review the Policy Change Audit Log</h4>"
        "<p>Scroll to the bottom of the Protected Files page to see the <b>Policy Change "
        "Audit Log</b>. This records every change to the protected-paths policy:</p>"
        "<ul>"
        "<li><b>UPSERT</b> (green) — a path was added or updated</li>"
        "<li><b>REMOVE</b> (red) — a path was removed</li>"
        "</ul>"
        "<p>Each entry shows who made the change, when, and which path was affected. This "
        "satisfies FedRAMP CM-6 (configuration management) — you have a complete record of "
        "who changed what, and when.</p>"

        "<h4>Removing a protected path</h4>"
        "<p>If you no longer want to monitor a path:</p>"
        "<ol>"
        "<li>Find the path in the Protected Paths list</li>"
        "<li>Click the <b>Remove</b> button on the right side of the path card</li>"
        "<li>Confirm the removal in the dialog</li>"
        "</ol>"
        "<p>The path is removed immediately and the updated policy is pushed to the agent(s) "
        "within 15 seconds. The removal is recorded in the Policy Change Audit Log.</p>"

        "<h4>Updating a protected path's settings</h4>"
        "<p>To change which actions are monitored or toggle recursive monitoring for an "
        "existing path, use the dashboard API:</p>"
        "<pre><code>POST /api/protected-paths/&lt;id&gt;/update\n"
        "Content-Type: application/json\n\n"
        "{\"actions\": \"read\", \"recursive\": false}</code></pre>"
        "<p>This is useful for fine-tuning a path that's generating too many events — "
        "e.g. switching from \"Read, Write, Open\" to \"Write only\" to reduce noise.</p>"

        "<h4>Which AI tools are detected?</h4>"
        "<p>Arckon monitors for the following AI/LLM tools (case-insensitive, matches "
        "process name or signing identity):</p>"
        "<table style='width:100%;border-collapse:collapse;font-size:12px;margin:10px 0'>"
        "<tr style='background:#f3f4f6'>"
        "<th style='padding:6px;text-align:left;border:1px solid #e5e7eb'>Category</th>"
        "<th style='padding:6px;text-align:left;border:1px solid #e5e7eb'>Tools detected</th>"
        "</tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>AI coding assistants</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Claude, Cursor, GitHub Copilot, Continue, Codeium, Aider</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>Local LLM runners</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Ollama, LM Studio, vLLM, LocalAI, llama-server, llama.cpp, KoboldCPP, Jan</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>Image generation</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>ComfyUI, Stable Diffusion WebUI, TabbyML</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>SaaS AI clients</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>ChatGPT, Gemini, Poe, Perplexity, Grok</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>MCP servers</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>mcp-server, FastMCP, any process with <code>@modelcontextprotocol</code> in its path</td></tr>"
        "</table>"
        "<p>If an AI tool you use isn't on this list, contact support — we can add it. "
        "The detection list is regularly updated as new AI tools emerge.</p>"

        "<h4>What happens behind the scenes (technical details)</h4>"
        "<p>For those who want to understand the full flow, here's exactly what happens "
        "from the moment you click \"Add\" to the moment you see an alert:</p>"
        "<ol>"
        "<li><b>You click Add</b> → the dashboard sends a POST to <code>/api/protected-paths</code> "
        "with the path, device, actions, and recursive flag</li>"
        "<li><b>Server stores the policy</b> → the path is encrypted with AES-256-GCM and "
        "stored in the <code>protected_paths</code> table; a record is written to the "
        "<code>protected_paths_audit</code> table (who, when, what)</li>"
        "<li><b>Server pushes the policy to the agent</b> → a <code>set_protected_paths</code> "
        "command is enqueued for the target device(s)</li>"
        "<li><b>Agent receives the policy</b> → on its next command poll (within 15 seconds), "
        "the agent receives the command, updates its local config, and starts (or updates) "
        "the platform collector</li>"
        "<li><b>Collector begins monitoring</b> → the platform-specific collector "
        "(ES framework on macOS, auditd on Linux, Event Log on Windows) starts watching "
        "for file access events on the protected paths</li>"
        "<li><b>AI tool accesses a protected file</b> → the OS generates an audit event; "
        "the collector captures it and checks if the accessing process is an AI tool</li>"
        "<li><b>Event is queued and reported</b> → the agent batches the event and POSTs it "
        "to <code>/api/agent/access-events</code> on the next scan cycle (or immediately for "
        "high-severity events)</li>"
        "<li><b>Server stores the event</b> → the event is appended to the tamper-evident "
        "SHA-256 hash chain in the <code>access_events</code> table</li>"
        "<li><b>Alert fires</b> → if the <code>ai_accessed_protected_file</code> trigger is "
        "enabled (default: yes) and the (device, path, process) combination hasn't alerted "
        "in the last 24 hours, the alert is dispatched to all configured channels</li>"
        "<li><b>Event appears in dashboard</b> → the access event shows up in the Access "
        "Events panel, the unreviewed badge increments, and the Chain Integrity indicator "
        "stays green (✓)</li>"
        "</ol>"
        "<p>The entire flow — from AI tool touching a file to you seeing the event — typically "
        "takes less than 30 seconds.</p>"

        "<h4>Troubleshooting: No events appearing</h4>"
        "<p>If you've added protected paths but no events are showing up, check these "
        "things in order:</p>"
        "<ol>"
        "<li><b>Is the agent running?</b> Check the Fleet page — the device should show a "
        "recent \"last seen\" time. If the agent is offline, events can't be collected.</li>"
        "<li><b>Are the prerequisites met?</b> On macOS, verify the ES Collector is running "
        "(<code>pgrep -fl arckon-es-collector</code>). On Linux, verify auditd is running "
        "(<code>sudo systemctl status auditd</code>). On Windows, verify the agent service "
        "is running as admin.</li>"
        "<li><b>Is an AI tool actually accessing the file?</b> Events only fire when an AI "
        "tool (Claude, Cursor, etc.) accesses the file — not when any process does. Try "
        "opening the protected file with a detected AI tool to test.</li>"
        "<li><b>Is the path correct?</b> The path must be absolute and must exist on the "
        "target device. Check that the path you entered matches the actual file location "
        "on the device. On macOS, paths are canonicalized (symlinks resolved) — "
        "<code>/etc</code> becomes <code>/private/etc</code>.</li>"
        "<li><b>Check the agent log:</b> <code>tail -50 /var/log/arckon-agent.log</code> "
        "(macOS/Linux) or check the Windows Event Viewer for the ArckonAgent service. "
        "Look for messages about \"Protected-files collector\" or \"access event\".</li>"
        "</ol>"

        "<h4>Troubleshooting: Too many events (alert fatigue)</h4>"
        "<p>If you're getting too many alerts:</p>"
        "<ol>"
        "<li><b>Narrow the actions filter</b> — change from \"Read, Write, Open\" to "
        "\"Write only\" if you only care about modifications</li>"
        "<li><b>Be more specific with paths</b> — instead of protecting <code>/etc</code> "
        "(which catches everything), protect specific files like <code>/etc/passwd</code> "
        "or <code>/etc/shadow</code></li>"
        "<li><b>Turn off recursive</b> — if you only care about a specific file, not a "
        "directory tree, uncheck the Recursive option</li>"
        "<li><b>Rely on the 24-hour dedup</b> — the same (device, path, process) only "
        "alerts once per 24 hours, so repeated access by the same tool won't spam you</li>"
        "</ol>"

        "<h3>Chain Integrity Verification</h3>"
        "<p>All access events are stored in a <b>SHA-256 hash chain</b> — each event's hash includes "
        "the previous event's hash. This makes retroactive tampering detectable: if any event is "
        "modified, the chain breaks for all subsequent events. The <b>Chain Integrity</b> indicator "
        "on the dashboard shows whether the chain is intact (✓) or broken (⚠).</p>"

        "<h3>Policy Change Audit Log</h3>"
        "<p>Every change to the protected-paths policy (add, update, remove) is recorded in the "
        "<b>Policy Change Audit Log</b> with the user who made the change, the timestamp, and the "
        "action taken. This satisfies FedRAMP CM-6 (configuration management) requirements.</p>"

        "<h3>Alert Configuration</h3>"
        "<p>Protected file access alerts use the same alert channels as other Arckon alerts. "
        "To enable or configure notifications:</p>"
        "<ol>"
        "<li>Go to <b>Settings</b> → <b>Alerts &amp; Notifications</b>.</li>"
        "<li>Configure your channels (Slack, Teams, Google Chat, webhook, email, PSA, Notion).</li>"
        "<li>The <b>AI accessed protected file</b> trigger is enabled by default.</li>"
        "<li>Alerts are deduplicated per (device, path, process) with a 24-hour cooldown — "
        "repeated access by the same AI tool to the same file only alerts once per day.</li>"
        "</ol>"

        "<h3>Security &amp; Privacy</h3>"
        "<ul>"
        "<li><b>No file contents are ever stored</b> — only the path, process name, PID, and action.</li>"
        "<li><b>Protected-path policy is encrypted at rest</b> with AES-256-GCM.</li>"
        "<li><b>Access events form a tamper-evident hash chain</b> (SHA-256).</li>"
        "<li><b>All communication is over HTTPS</b> with agent-bearer token authentication.</li>"
        "<li><b>Collectors read audit events only</b> — no write or modify capability (least privilege).</li>"
        "<li><b>Rate limited</b> — max 100 events per batch, max 1 batch per 30 seconds per agent.</li>"
        "</ul>"

        "<h3>macOS: Installing the ES Collector</h3>"
        "<p>The macOS collector uses Apple's <b>Endpoint Security framework</b> — the same "
        "kernel-level monitoring API used by CrowdStrike, SentinelOne, and other enterprise "
        "EDR tools. It requires a small, signed, notarized helper app called "
        "<code>ArckonESCollector.app</code> that runs as a root LaunchDaemon and streams "
        "file-access events to the Arckon agent.</p>"

        "<p>There are two ways to install it: <b>MDM deployment</b> (for managed fleets — "
        "fully automatic, no user interaction) or <b>manual install</b> (for standalone Macs "
        "— one manual step in System Settings).</p>"

        "<h4>What gets installed</h4>"
        "<table style='width:100%;border-collapse:collapse;font-size:12px;margin-bottom:12px'>"
        "<tr style='background:#f3f4f6'>"
        "<th style='padding:8px;text-align:left;border:1px solid #e5e7eb'>Component</th>"
        "<th style='padding:8px;text-align:left;border:1px solid #e5e7eb'>Location</th>"
        "<th style='padding:8px;text-align:left;border:1px solid #e5e7eb'>Purpose</th>"
        "</tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><code>ArckonESCollector.app</code></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'><code>/Library/Arckon/</code></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Signed, notarized ES helper binary</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'>LaunchDaemon plist</td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'><code>/Library/LaunchDaemons/ai.mfdynamics.arckon-es-collector.plist</code></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Auto-starts the ES helper on boot, keeps it alive</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'>Full Disk Access (TCC)</td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>System Settings → Privacy &amp; Security</td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Apple permission required for ES framework access</td></tr>"
        "</table>"

        "<h4>Option A: MDM Deployment (Recommended — Zero User Interaction)</h4>"
        "<p>For Macs managed by Jamf, Kandji, Intune, Mosyle, or Apple Business Manager, "
        "the entire deployment is silent. The PPPC (Privacy Preferences Policy Control) "
        "profile pre-grants Full Disk Access so there's no manual System Settings step.</p>"

        "<p><b>You need two artifacts</b> (both signed and notarized by M. F. Dynamics LLC):</p>"
        "<ul>"
        "<li><code>Arckon-ES-Collector-1.0.34.pkg</code> — the .pkg installer that deploys the ES helper + LaunchDaemon</li>"
        "<li><code>arckon-es-collector.pppc.mobileconfig</code> — the MDM configuration profile that pre-grants Full Disk Access</li>"
        "</ul>"

        "<p><b>Deploy in this exact order</b> (the PPPC profile must be installed before or "
        "with the .pkg so Full Disk Access is already granted when the daemon first starts):</p>"

        "<h5>Step 1: Upload the PPPC Profile to your MDM</h5>"
        "<p>This profile tells macOS to silently grant Full Disk Access to the Arckon ES "
        "helper. Without it, each user would have to manually click through System Settings.</p>"

        "<p><b>Jamf Pro:</b></p>"
        "<ol>"
        "<li>Log in to Jamf Pro → <b>Computers</b> → <b>Configuration Profiles</b> → <b>New</b></li>"
        "<li>Set the name to <code>Arckon ES Collector — Full Disk Access</code></li>"
        "<li>Set Level to <b>Computer-level</b></li>"
        "<li>Scroll down to <b>Application &amp; Custom Settings</b></li>"
        "<li>Click <b>Upload</b> and select <code>arckon-es-collector.pppc.mobileconfig</code></li>"
        "<li>Click the <b>Scope</b> tab and select the target devices or device group</li>"
        "<li>Click <b>Save</b> → the profile deploys on next MDM check-in</li>"
        "</ol>"

        "<p><b>Kandji:</b></p>"
        "<ol>"
        "<li>Log in to Kandji → <b>Library</b> → <b>New Profile</b> → <b>Custom Profile</b></li>"
        "<li>Set the name to <code>Arckon ES Collector — Full Disk Access</code></li>"
        "<li>Upload <code>arckon-es-collector.pppc.mobileconfig</code></li>"
        "<li>Click <b>Scope</b> and select target devices</li>"
        "<li>Click <b>Save &amp; Deploy</b></li>"
        "</ol>"

        "<p><b>Microsoft Intune:</b></p>"
        "<ol>"
        "<li>Log in to Microsoft Intune → <b>Devices</b> → <b>macOS</b> → <b>Configuration profiles</b> → <b>Create profile</b></li>"
        "<li>Platform: <b>macOS</b> → Profile type: <b>Templates</b> → <b>Custom</b></li>"
        "<li>Set the name to <code>Arckon ES Collector — Full Disk Access</code></li>"
        "<li>Under <b>Custom configuration settings</b>, click <b>Upload</b> and select <code>arckon-es-collector.pppc.mobileconfig</code></li>"
        "<li>Click <b>Assignments</b> and select the target device groups</li>"
        "<li>Click <b>Create</b></li>"
        "</ol>"

        "<p><b>Mosyle Fuse:</b></p>"
        "<ol>"
        "<li>Log in to Mosyle Fuse → <b>Management</b> → <b>Profiles</b> → <b>Custom Profile</b></li>"
        "<li>Set the name to <code>Arckon ES Collector — Full Disk Access</code></li>"
        "<li>Upload <code>arckon-es-collector.pppc.mobileconfig</code></li>"
        "<li>Click <b>Scope</b> and select target devices</li>"
        "<li>Click <b>Save &amp; Deploy</b></li>"
        "</ol>"

        "<p><b>Apple Business Manager (ABM) / Apple School Manager (ASM):</b></p>"
        "<p>If your MDM is linked to ABM/ASM, the PPPC profile is pushed automatically to "
        "all enrolled devices through your MDM vendor's ABM integration. Follow your MDM "
        "vendor's instructions for uploading a custom configuration profile — the steps are "
        "the same as above for your specific MDM.</p>"

        "<h5>Step 2: Deploy the .pkg Installer via your MDM</h5>"
        "<p>This installs the ES helper app and its LaunchDaemon on each Mac.</p>"

        "<p><b>Jamf Pro:</b></p>"
        "<ol>"
        "<li><b>Computer Management</b> → <b>Packages</b> → <b>New</b> → <b>Upload</b></li>"
        "<li>Select <code>Arckon-ES-Collector-1.0.34.pkg</code> and upload it</li>"
        "<li>Go to <b>Computers</b> → <b>Policies</b> → <b>New</b></li>"
        "<li>Set Trigger to <b>Enrollment</b> (installs on new enrollments) or <b>Recurring check-in</b> (installs on next check-in for existing devices)</li>"
        "<li>Under <b>Packages</b>, select the Arckon ES Collector package → Action: <b>Install</b></li>"
        "<li>Click <b>Scope</b> and select the same devices as the PPPC profile</li>"
        "<li>Click <b>Save</b></li>"
        "</ol>"

        "<p><b>Kandji:</b></p>"
        "<ol>"
        "<li><b>Library</b> → <b>New App</b> → <b>Custom App</b></li>"
        "<li>Upload <code>Arckon-ES-Collector-1.0.34.pkg</code></li>"
        "<li>Set Distribution Method to <b>Auto-install</b></li>"
        "<li>Click <b>Scope</b> and select the same devices as the PPPC profile</li>"
        "<li>Click <b>Save &amp; Deploy</b></li>"
        "</ol>"

        "<p><b>Microsoft Intune:</b></p>"
        "<ol>"
        "<li><b>Apps</b> → <b>macOS</b> → <b>Add</b> → <b>Line-of-business app</b></li>"
        "<li>Upload <code>Arckon-ES-Collector-1.0.34.pkg</code></li>"
        "<li>Fill in app details (name, publisher, etc.)</li>"
        "<li>Click <b>Assignments</b> and select the same device groups as the PPPC profile</li>"
        "<li>Click <b>Create</b></li>"
        "</ol>"

        "<p><b>Mosyle Fuse:</b></p>"
        "<ol>"
        "<li><b>Management</b> → <b>Apps</b> → <b>Custom App</b></li>"
        "<li>Upload <code>Arckon-ES-Collector-1.0.34.pkg</code></li>"
        "<li>Set Auto-install to <b>Enabled</b></li>"
        "<li>Click <b>Scope</b> and select the same devices as the PPPC profile</li>"
        "<li>Click <b>Save &amp; Deploy</b></li>"
        "</ol>"

        "<h5>Step 3: Deploy the Arckon Agent</h5>"
        "<p>Deploy the Arckon agent to the same devices using your MDM's package deployment "
        "(same method as Step 2, using the agent installer package), or users can run the "
        "standard install command:</p>"
        "<pre><code>curl -sSL https://arckon.riskraven.ai/install.sh | sudo bash -s -- --server https://arckon.riskraven.ai --token YOUR_TOKEN</code></pre>"
        "<p>The agent installer will detect the already-installed ES helper and automatically "
        "connect to it — no special configuration needed.</p>"

        "<h5>Step 4: Verify (optional — confirms everything is working)</h5>"
        "<p>On any managed Mac, run these commands in Terminal to verify the deployment:</p>"
        "<pre><code># Check the LaunchDaemon is loaded and running\n"
        "sudo launchctl print system/ai.mfdynamics.arckon-es-collector | head -5\n\n"
        "# Check the ES helper process is running\n"
        "pgrep -fl arckon-es-collector\n\n"
        "# Check the PPPC profile was installed by MDM\n"
        "profiles show -type configuration | grep arckon\n\n"
        "# Check the Unix socket exists (agent connects here)\n"
        "ls -la /var/run/arckon-es-collector.sock\n\n"
        "# Check the agent is connected to the ES helper\n"
        "tail -20 /var/log/arckon-agent.log | grep -i \"ES.*connected\"</code></pre>"
        "<p>If all commands return results, Protected Files monitoring is fully operational "
        "on that Mac. Add protected paths in the dashboard and events will start flowing.</p>"

        "<h5>What happens on each managed Mac (automatically, no user prompts):</h5>"
        "<ol>"
        "<li><b>MDM pushes the PPPC profile</b> → Full Disk Access is silently pre-granted for <code>ai.mfdynamics.arckon.agent</code></li>"
        "<li><b>MDM pushes the .pkg</b> → <code>ArckonESCollector.app</code> installed to <code>/Library/Arckon/</code>, LaunchDaemon loaded, ES daemon starts</li>"
        "<li><b>MDM pushes (or user installs) the Arckon agent</b> → agent connects to the ES daemon's Unix socket, begins monitoring</li>"
        "<li><b>Admin adds protected paths in dashboard</b> → policy pushed to agent within 15 seconds, monitoring active</li>"
        "</ol>"
        "<p><b>No user interaction required at any point.</b> The entire deployment is silent.</p>"

        "<h4>Option B: Manual Install (Standalone / Non-Managed Macs)</h4>"
        "<p>For Macs that are <b>not</b> enrolled in MDM, Apple requires one manual step in "
        "System Settings (TCC permissions cannot be granted by a script on non-managed Macs "
        "— this is a deliberate Apple security boundary).</p>"
        "<ol>"
        "<li>Install the .pkg:<br><code>sudo installer -pkg Arckon-ES-Collector-1.0.34.pkg -target /</code></li>"
        "<li>Open <b>System Settings</b> → <b>Privacy &amp; Security</b> → <b>Full Disk Access</b></li>"
        "<li>Click the <b>+</b> button</li>"
        "<li>Navigate to <code>/Library/Arckon/ArckonESCollector.app</code> and select it</li>"
        "<li>Make sure the toggle next to <code>arckon-es-collector</code> is <b>ON</b></li>"
        "<li>Install the Arckon agent:<br><code>curl -sSL https://arckon.riskraven.ai/install.sh | sudo bash -s -- --server https://arckon.riskraven.ai --token YOUR_TOKEN</code></li>"
        "</ol>"
        "<p>If the ES collector is not installed, the agent continues to work normally for "
        "all other Arckon features — Protected Files monitoring is simply not active on "
        "that Mac until the ES helper is installed.</p>"

        "<h4>Troubleshooting macOS Deployment</h4>"

        "<p><b>ES daemon won't start (\"not permitted\" error):</b></p>"
        "<p>This means Full Disk Access was not granted. On MDM-managed Macs, verify the "
        "PPPC profile is installed:</p>"
        "<pre><code>profiles show -type configuration | grep arckon</code></pre>"
        "<p>If no profile appears, the MDM hasn't delivered it yet — check your MDM scope "
        "and wait for the next check-in. On standalone Macs, repeat the manual System "
        "Settings step above.</p>"

        "<p><b>ES daemon running but no events in dashboard:</b></p>"
        "<p>Check that the agent is connected to the ES helper's Unix socket:</p>"
        "<pre><code>ls -la /var/run/arckon-es-collector.sock\n"
        "tail -30 /var/log/arckon-agent.log | grep -i \"ES.*protected.*collector\"</code></pre>"
        "<p>If the socket doesn't exist, the ES daemon isn't running. If the agent log "
        "doesn't mention the ES collector, restart the agent:<br><code>sudo launchctl kickstart -k system/ai.mfdynamics.arckon-agent</code></p>"

        "<p><b>PPPC profile installed but Full Disk Access still not granted:</b></p>"
        "<p>Verify the bundle ID in the PPPC profile matches exactly: "
        "<code>ai.mfdynamics.arckon.agent</code>. If the profile references a different "
        "bundle ID, macOS will not grant the permission. Re-download the profile from "
        "the Arckon dashboard or your deployment package.</p>"

        "<p><b>\"missing entitlement\" error in the ES daemon log:</b></p>"
        "<p>This means the <code>ArckonESCollector.app</code> was not properly signed with "
        "the Endpoint Security entitlement. Re-download the official .pkg from the Arckon "
        "dashboard — do not re-sign or modify the app. The official build is signed by "
        "M. F. Dynamics LLC (Team ID <code>SWRJ6ZV39K</code>) and notarized by Apple.</p>"

        "<h4>Code Signing &amp; Trust Details</h4>"
        "<table style='width:100%;border-collapse:collapse;font-size:12px;margin-bottom:12px'>"
        "<tr style='background:#f3f4f6'>"
        "<th style='padding:6px;text-align:left;border:1px solid #e5e7eb'>Property</th>"
        "<th style='padding:6px;text-align:left;border:1px solid #e5e7eb'>Value</th>"
        "</tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'>Bundle ID</td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'><code>ai.mfdynamics.arckon.agent</code></td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'>Team ID</td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'><code>SWRJ6ZV39K</code> (M. F. Dynamics LLC)</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'>Signing identity</td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Developer ID Application: M. F. Dynamics LLC</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'>Installer identity</td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Developer ID Installer: M. F. Dynamics LLC</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'>Notarization</td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Apple status: Accepted (stapled ticket included)</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'>Entitlement</td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'><code>com.apple.developer.endpoint-security.client</code> (approved by Apple 2026-07-10)</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'>Minimum macOS</td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>macOS 12.0 (Monterey) or later</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'>Architecture</td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Universal (arm64 + x86_64)</td></tr>"
        "</table>"

        "<p><b>Code requirement</b> (for custom PPPC profiles or Gatekeeper verification):</p>"
        "<pre><code>identifier \"ai.mfdynamics.arckon.agent\" and anchor apple generic and\n"
        "certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and\n"
        "certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and\n"
        "certificate leaf[subject.OU] = SWRJ6ZV39K</code></pre>"

        "<h4>Linux: Prerequisites (Auto-Installed)</h4>"
        "<p>On Linux, the Arckon agent installer (<code>install.sh</code>) automatically "
        "installs <code>auditd</code> (the Linux audit daemon) if it's not already present. "
        "The agent runs as root (required by the installer), which is needed for "
        "<code>auditctl</code> and <code>ausearch</code> access.</p>"
        "<p>Supported package managers: <code>apt-get</code> (Debian/Ubuntu), <code>yum</code> "
        "(RHEL/CentOS), <code>dnf</code> (Fedora/RHEL 8+). No manual steps required.</p>"

        "<h4>Windows: Prerequisites (None Required)</h4>"
        "<p>On Windows, the agent installer (<code>install.ps1</code>) requires admin "
        "privileges (<code>#Requires -RunAsAdministrator</code>), which is all that's needed "
        "for Windows Event Log access (Event ID 4663 for file access, 4624 for logins). "
        "No additional packages or configuration needed — Protected Files monitoring works "
        "immediately after agent install.</p>"

        "<h3>FedRAMP Control Mapping</h3>"
        "<table style='width:100%;border-collapse:collapse;font-size:12px'>"
        "<tr style='background:#f3f4f6'>"
        "<th style='padding:6px;text-align:left;border:1px solid #e5e7eb'>Control</th>"
        "<th style='padding:6px;text-align:left;border:1px solid #e5e7eb'>Implementation</th>"
        "</tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>AC-3</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Session auth for policy management, agent-bearer auth for event ingestion</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>AC-6</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Collectors read audit events only — no write/modify capability</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>AU-2</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>SHA-256 hash chain for all access events — tamper-evident</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>AU-6</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Dashboard review UI for access events; chain integrity verification</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>AU-12</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Collectors generate events on every protected-path access by AI process</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>SC-8</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>All agent↔server communication over HTTPS (TLS)</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>SC-13</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>AES-256-GCM encryption at rest for protected-path policy</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>SI-4</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Continuous monitoring for AI process access to protected files</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>CM-2</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Protected-path policy is versioned; changes audit-logged</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>CM-6</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>Policy stored server-side; all changes recorded in audit log</td></tr>"
        "<tr><td style='padding:6px;border:1px solid #e5e7eb'><b>MP-3</b></td>"
        "<td style='padding:6px;border:1px solid #e5e7eb'>No file contents stored — only path, process, action metadata</td></tr>"
        "</table>"
    )

    protected_cloud_assets = (
        "<p><b>Protected Cloud Assets</b> alerts when a configured cloud audit source reports "
        "access to an explicitly protected S3 bucket, Azure Blob container, Google Cloud Storage "
        "bucket, or Google Workspace Drive file. Arckon stores normalized access metadata, not "
        "file contents or raw provider audit logs.</p>"

        "<h3>How alerts work</h3>"
        "<ol>"
        "<li>An administrator adds a narrow resource policy in <b>Protected Cloud Assets</b>.</li>"
        "<li>A customer-managed forwarder reads the provider's audit events and sends matching "
        "metadata to the tenant's authenticated Arckon endpoint.</li>"
        "<li>Arckon matches the event to the policy, records it in a tamper-evident audit chain, "
        "and sends a CRITICAL <code>PROTECTED-CLOUD-ASSET-ACCESS</code> alert.</li>"
        "</ol>"

        "<p><b>Who accessed the asset:</b> Arckon displays the identity in the provider's audit "
        "event, not the delegated administrator or service account used to collect logs. If a "
        "person accesses Drive directly, their Workspace account is shown. If automation accesses "
        "it using a service identity, that service identity is shown. Shared credentials cannot be "
        "attributed to an individual beyond what the provider records.</p>"

        "<div style='background:#fff7ed;border:1px solid #fed7aa;border-radius:6px;padding:12px 14px;margin:14px 0'>"
        "<b>Timing:</b> protected endpoint files can be observed at the operating-system level. "
        "Cloud assets depend on the provider publishing an audit event and the forwarder polling or "
        "receiving it. Arckon polls every 30 seconds, but Google publishes audit events on a "
        "variable asynchronous schedule. Do not represent this as instantaneous prevention or a "
        "guaranteed sub-minute alert."
        "</div>"

        "<h3>Add a cloud policy</h3>"
        "<ol>"
        "<li>Open <b>Protected Cloud Assets</b> and select <b>Add Cloud Policy</b>.</li>"
        "<li>Select the provider and enter an explicit scope. Wildcards, console URLs, ARNs, and "
        "bare IDs are rejected.</li>"
        "<li>Add the optional account, subscription, project, or Workspace domain to prevent an "
        "event from another environment matching.</li>"
        "<li>Set <b>Alert mode</b> to <b>All access</b> to alert on both person and automated access, "
        "<b>Automation only</b> to alert only on AI/service-account identities, or "
        "<b>Human only</b> to alert only on human access.</li>"
        "<li>Save the policy, then select <b>Show Cloud Ingest Token</b>. Store that token in the "
        "customer's secret manager; it authenticates the forwarder to this tenant only.</li>"
        "</ol>"

        "<table style='width:100%;border-collapse:collapse;font-size:13px'>"
        "<tr style='background:#f3f4f6'><th style='padding:8px;text-align:left;border:1px solid #e5e7eb'>Provider</th>"
        "<th style='padding:8px;text-align:left;border:1px solid #e5e7eb'>Scope to enter</th>"
        "<th style='padding:8px;text-align:left;border:1px solid #e5e7eb'>Audit source</th></tr>"
        "<tr><td style='padding:8px;border:1px solid #e5e7eb'>AWS S3</td><td style='padding:8px;border:1px solid #e5e7eb'><code>s3://bucket/prefix</code></td><td style='padding:8px;border:1px solid #e5e7eb'>CloudTrail S3 data events</td></tr>"
        "<tr><td style='padding:8px;border:1px solid #e5e7eb'>Azure Blob</td><td style='padding:8px;border:1px solid #e5e7eb'><code>azure://storage-account/container/prefix</code></td><td style='padding:8px;border:1px solid #e5e7eb'>Storage diagnostic data-plane logs</td></tr>"
        "<tr><td style='padding:8px;border:1px solid #e5e7eb'>GCP Cloud Storage</td><td style='padding:8px;border:1px solid #e5e7eb'><code>gs://bucket/prefix</code></td><td style='padding:8px;border:1px solid #e5e7eb'>Cloud Audit Logs Data Access</td></tr>"
        "<tr><td style='padding:8px;border:1px solid #e5e7eb'>Google Workspace Drive</td><td style='padding:8px;border:1px solid #e5e7eb'><code>gworkspace://DOCUMENT_ID</code></td><td style='padding:8px;border:1px solid #e5e7eb'>Admin SDK Reports API Drive audit log</td></tr>"
        "</table>"

        "<h3>Google Workspace Drive setup</h3>"
        "<p>Use this procedure for Google Docs, Sheets, Slides, and Drive files. It requires a "
        "customer-owned Google Cloud project and a Google Workspace Super Admin.</p>"
        "<ol>"
        "<li>Open the Drive document. Copy the ID between <code>/d/</code> and the next "
        "<code>/</code> in its URL, then create the policy as "
        "<code>gworkspace://DOCUMENT_ID</code>.</li>"
        "<li>In the customer Google Cloud project, enable the <b>Admin SDK API</b> and create a "
        "dedicated service account with domain-wide delegation enabled.</li>"
        "<li>In Google Admin Console, go to <b>Security</b> &gt; <b>Access and data control</b> "
        "&gt; <b>API controls</b> &gt; <b>Manage Domain Wide Delegation</b>. Add the service "
        "account's numeric OAuth client ID and authorize only "
        "<code>https://www.googleapis.com/auth/admin.reports.audit.readonly</code>.</li>"
        "<li>Run the bundled <code>gworkspace_drive_forwarder.py</code> in the customer "
        "environment every 30 seconds. Use <code>--arckon-token-file</code>, not a token in the "
        "command line.</li>"
        "<li>Access the protected document, wait for the provider audit event and one forwarder "
        "poll, then confirm the Cloud Access Event and CRITICAL alert in Arckon.</li>"
        "</ol>"

        "<p><b>Folder policies:</b> the bundled Drive forwarder sends individual document IDs. "
        "A folder policy such as <code>gworkspace://Protected/Financial</code> requires a "
        "customer-managed enrichment step that supplies the normalized folder path for every "
        "audit event.</p>"

        "<h3>Troubleshooting</h3>"
        "<ul>"
        "<li><b>Policy exists but no cloud event:</b> verify the provider audit source and the "
        "forwarder are running. A policy alone does not observe cloud access.</li>"
        "<li><b>Drive forwarder returns 403:</b> confirm the numeric client ID and exact "
        "audit-read scope in Domain Wide Delegation, then allow for Google authorization propagation.</li>"
        "<li><b>Drive forwarder returns 401:</b> replace the per-tenant Arckon ingest-token file.</li>"
        "<li><b>Event appears but no notification:</b> verify the protected-cloud-asset alert "
        "trigger and a notification channel under <b>Settings</b>.</li>"
        "</ul>"

        "<p>For the complete deployment command, secret storage requirements, and ownership "
        "model, see <code>docs/GOOGLE_WORKSPACE_DRIVE_FORWARDER.md</code> in the Arckon release.</p>"
    )

    etmf_completeness = (
        "<p><b>eTMF Completeness</b> assesses whether your Trial Master File documents are "
        "present, approved, and meet ALCOA+ data integrity standards for the current study "
        "phase. It compares your eTMF metadata against the DIA TMF Reference Model to identify "
        "missing documents, unsigned approvals, version control gaps, and AI-generated content "
        "without human review.</p>"

        "<h3>What it checks</h3>"
        "<ul>"
        "<li><b>Completeness:</b> are all required documents present for the current phase "
        "(Setup, Conduct, or Closeout)?</li>"
        "<li><b>Signatures:</b> are required signatures recorded for documents that need them?</li>"
        "<li><b>Version control:</b> are version numbers recorded for documents that require it?</li>"
        "<li><b>AI provenance:</b> is AI-generated content documented with a human reviewer?</li>"
        "<li><b>ALCOA+ scoring:</b> all 9 data integrity dimensions assessed per document</li>"
        "</ul>"

        "<h3>How data gets here</h3>"
        "<p>Your eTMF system (e.g., Veeva Vault, PhlexElection) sends document metadata to "
        "Arckon's ingest API via a forwarder script. Arckon does not access your eTMF directly "
        "or receive document contents — only metadata (artifact type, study ID, version, "
        "status, author, approver, signatures, AI provenance).</p>"

        "<h3>Setup: Veeva Vault</h3>"
        "<ol>"
        "<li>Get your Arckon ingest token from <b>Protected Cloud Assets &rarr; Show Cloud Ingest Token</b>.</li>"
        "<li>Install the forwarder: <code>pip install requests</code></li>"
        "<li>Download <code>etmf_forwarder.py</code> from the Arckon release.</li>"
        "<li>Test manually:"
        "<pre><code>python3 etmf_forwarder.py \\\n"
        "  --etmf-system veeva \\\n"
        "  --vault-url https://myvault.veevavault.com \\\n"
        "  --vault-username admin@company.com \\\n"
        "  --vault-password \"$VAULT_PASSWORD\" \\\n"
        "  --arckon-url https://arckon.riskraven.ai \\\n"
        "  --arckon-token-file /etc/arckon/ingest-token \\\n"
        "  --study-id NCT05567890 \\\n"
        "  --state-file /var/lib/arckon-etmf/state</code></pre></li>"
        "<li>Schedule every 5 minutes via the included systemd timer "
        "(<code>arckon-etmf-forwarder@.timer</code>).</li>"
        "<li>Open Arckon &rarr; eTMF Completeness (under Regulated AI) and select your study.</li>"
        "</ol>"

        "<h3>Supported systems</h3>"
        "<ul>"
        "<li><b>Veeva Vault</b> (REST API v20.3+)</li>"
        "<li><b>PhlexElection</b> (via generic REST adapter)</li>"
        "<li><b>Any REST API</b> (via generic adapter — provide your own endpoint URL)</li>"
        "</ul>"

        "<h3>Troubleshooting</h3>"
        "<ul>"
        "<li><b>No data on dashboard:</b> verify the forwarder ran — check the state file and logs.</li>"
        "<li><b>401 Unauthorized:</b> the ingest token is wrong or expired — get a new one from the dashboard.</li>"
        "<li><b>No new documents:</b> the state file may be ahead — delete it to re-sync all documents.</li>"
        "<li><b>Veeva auth failed:</b> verify Vault URL, username, and password.</li>"
        "</ul>"

        "<p>For complete setup instructions, see <code>docs/REGULATED_AI_SETUP.md</code> in the Arckon release.</p>"
    )

    model_monitoring = (
        "<p><b>Model Monitoring</b> tracks your AI/ML models for version drift, performance "
        "threshold breaches, and missing runtime observations. It ensures that approved "
        "models continue performing as validated and that no unapproved models are in use.</p>"

        "<h3>What it detects</h3>"
        "<ul>"
        "<li><b>Version drift:</b> runtime metrics reference a different version than approved</li>"
        "<li><b>Threshold breaches:</b> performance or error rate exceeding approved limits</li>"
        "<li><b>Monitoring gaps:</b> approved models with no recent metric observations</li>"
        "<li><b>Approval gaps:</b> models in use without recorded approval</li>"
        "</ul>"

        "<h3>How data gets here</h3>"
        "<p>Your model registry (e.g., MLflow, Weights & Biases) sends model metadata and "
        "runtime metrics to Arckon's ingest API via a forwarder script. Arckon does not "
        "access your registry directly or receive model weights — only metadata and metric values.</p>"

        "<h3>Setup: MLflow</h3>"
        "<ol>"
        "<li>Get your Arckon ingest token from <b>Protected Cloud Assets &rarr; Show Cloud Ingest Token</b>.</li>"
        "<li>Install the forwarder: <code>pip install requests</code></li>"
        "<li>Download <code>model_registry_forwarder.py</code> from the Arckon release.</li>"
        "<li>Test manually:"
        "<pre><code>python3 model_registry_forwarder.py \\\n"
        "  --registry mlflow \\\n"
        "  --mlflow-url http://localhost:5000 \\\n"
        "  --arckon-url https://arckon.riskraven.ai \\\n"
        "  --arckon-token-file /etc/arckon/ingest-token \\\n"
        "  --state-file /var/lib/arckon-model-monitor/state</code></pre></li>"
        "<li>Schedule every 5 minutes via the included systemd timer "
        "(<code>arckon-model-forwarder@.timer</code>).</li>"
        "<li>Open Arckon &rarr; Model Monitoring (under Regulated AI).</li>"
        "</ol>"

        "<h3>Supported systems</h3>"
        "<ul>"
        "<li><b>MLflow</b> (open source model registry)</li>"
        "<li><b>Weights & Biases</b> (via generic adapter)</li>"
        "<li><b>Any REST API</b> (via generic adapter)</li>"
        "</ul>"

        "<p>For complete setup instructions, see <code>docs/REGULATED_AI_SETUP.md</code> in the Arckon release.</p>"
    )

    data_provenance_academy = (
        "<p><b>Data Provenance</b> tracks your training datasets for integrity violations, "
        "unapproved training, lineage breaks, and data anomalies. It ensures that AI models "
        "are only trained on approved, verified data.</p>"

        "<h3>What it detects</h3>"
        "<ul>"
        "<li><b>Integrity violations:</b> checksum mismatches, unapproved dataset modifications</li>"
        "<li><b>Unapproved training:</b> models trained on datasets that haven't been approved</li>"
        "<li><b>Lineage breaks:</b> training runs referencing unregistered datasets</li>"
        "<li><b>Data anomalies:</b> schema changes, distribution shifts</li>"
        "</ul>"

        "<h3>How data gets here</h3>"
        "<p>Your data pipeline system (e.g., DVC, Apache Airflow) sends dataset metadata and "
        "pipeline events to Arckon's ingest API via a forwarder script. Arckon does not access "
        "your pipeline directly or receive dataset contents — only metadata and event records.</p>"

        "<h3>Setup: DVC</h3>"
        "<ol>"
        "<li>Get your Arckon ingest token from <b>Protected Cloud Assets &rarr; Show Cloud Ingest Token</b>.</li>"
        "<li>Install the forwarder: <code>pip install requests dvc</code></li>"
        "<li>Download <code>data_pipeline_forwarder.py</code> from the Arckon release.</li>"
        "<li>Test manually:"
        "<pre><code>python3 data_pipeline_forwarder.py \\\n"
        "  --pipeline dvc \\\n"
        "  --dvc-repo /path/to/your/dvc/repo \\\n"
        "  --arckon-url https://arckon.riskraven.ai \\\n"
        "  --arckon-token-file /etc/arckon/ingest-token \\\n"
        "  --state-file /var/lib/arckon-data-provenance/state</code></pre></li>"
        "<li>Schedule every 5 minutes via the included systemd timer "
        "(<code>arckon-data-forwarder@.timer</code>).</li>"
        "<li>Open Arckon &rarr; Data Provenance (under Regulated AI).</li>"
        "</ol>"

        "<h3>Supported systems</h3>"
        "<ul>"
        "<li><b>DVC</b> (Data Version Control)</li>"
        "<li><b>Apache Airflow</b> (via REST API)</li>"
        "<li><b>Any REST API</b> (via generic adapter)</li>"
        "</ul>"

        "<p>For complete setup instructions, see <code>docs/REGULATED_AI_SETUP.md</code> in the Arckon release.</p>"
    )

    templates = (
        "<p>These customer-safe starter templates are designed to be adapted to your organization. "
        "They are not completed compliance documents. Have the responsible owner review and approve each one before relying on it.</p>"
        "<h3 id='ai-usage-policy'>AI Usage Policy</h3>"
        "<pre><code># AI Usage Policy\n\nOrganization: [ORGANIZATION]\nOwner: [OWNER]\nReview date: [DATE]\n\n## Approved AI tools\n[List approved tools and permitted use cases.]\n\n## Prohibited data\n[Define data that must not be entered into AI tools.]\n\n## Responsibilities\n[Assign approval, monitoring, and exception responsibilities.]</code></pre>"
        "<h3 id='data-retention-policy'>AI Data Retention Policy</h3>"
        "<pre><code># AI Data Retention Policy\n\nOrganization: [ORGANIZATION]\nOwner: [OWNER]\nReview date: [DATE]\n\n| Data category | Storage location | Retention period | Deletion method | Owner |\n| --- | --- | --- | --- | --- |\n| Prompt and response logs | [LOCATION] | [PERIOD] | [METHOD] | [OWNER] |\n| Vector embeddings | [LOCATION] | [PERIOD] | [METHOD] | [OWNER] |\n| Provider-side data | [LOCATION] | [PERIOD] | [METHOD] | [OWNER] |</code></pre>"
        "<h3 id='ai-incident-response-plan'>AI Incident Response Plan</h3>"
        "<pre><code># AI Incident Response Plan\n\nOrganization: [ORGANIZATION]\nIncident owner: [OWNER]\nVendor security contact: [CONTACT]\n\n## AI incident definition\n[Define data leakage, prompt injection, unsafe output, and unauthorized tool use.]\n\n## Containment\n[Document the AI kill switch and who may invoke it.]\n\n## Evidence\n[Identify logs, prompts, model settings, and access records to preserve.]\n\n## Notification\n[Identify internal, customer, legal, vendor, and regulator notifications.]</code></pre>"
        "<h3 id='ai-asset-inventory'>AI Asset Inventory</h3>"
        "<pre><code># AI Asset Inventory\n\n| System | Provider | Model | Purpose | Owner | Data processed |\n| --- | --- | --- | --- | --- | --- |\n| [NAME] | [PROVIDER] | [MODEL] | [PURPOSE] | [OWNER] | [DATA] |</code></pre>"
        "<h3 id='ai-runtime-config'>AI Runtime Audit Configuration</h3>"
        "<p>Enable only controls that are genuinely operated and reviewed by your organization.</p>"
        "<pre><code>{\n  \"monitoring\": {\n    \"enabled\": true,\n    \"retention_days\": 30,\n    \"prompt_audit\": true\n  }\n}</code></pre>"
    )

    siem_tools = (
        "<p>The <b>SIEM &amp; Tool Integrations</b> tab connects Arckon to your security stack. "
        "Each integration has its own card. Enable it, fill in the required fields, click <b>Test</b>, then click <b>Save</b>. "
        "Findings are forwarded automatically when a scan completes.</p>"

        "<h3>PSA &amp; Ticketing</h3>"
        "<p>Auto-create tickets when CRITICAL or HIGH findings are detected. Only one PSA can be active at a time. "
        "MSP admins can also choose a <b>Client Org</b> to override settings per client.</p>"

        "<h4>ConnectWise Manage</h4>"
        "<ol>"
        "<li>Open the <b>SIEM &amp; Tool Integrations</b> tab and find the ConnectWise card.</li>"
        "<li>Toggle <b>Enabled</b> on.</li>"
        "<li>Enter your ConnectWise site (e.g., <code>na.myconnectwise.net</code>), <b>Company ID</b>, <b>Public Key</b>, <b>Private Key</b>, and <b>Client ID</b>.</li>"
        "<li>Enter the <b>Service Board</b> name (must exist in ConnectWise) and the <b>Company Name</b> for the target client.</li>"
        "<li>Click <b>Test</b> to verify credentials.</li>"
        "<li>Click <b>Save</b>.</li>"
        "</ol>"

        "<h4>Autotask PSA</h4>"
        "<ol>"
        "<li>Toggle the Autotask card to Enabled.</li>"
        "<li>Enter your zone (usually <code>webservices2</code>), API <b>Username</b>, <b>API Key</b>, and <b>Account ID</b>.</li>"
        "<li>Set the <b>Queue ID</b> and <b>Priority ID</b> for new tickets.</li>"
        "<li>Click <b>Test</b>, then <b>Save</b>.</li>"
        "</ol>"

        "<h4>HaloPSA</h4>"
        "<ol>"
        "<li>Toggle the HaloPSA card to Enabled.</li>"
        "<li>Enter your <b>Tenant</b> name, <b>Client ID</b>, and <b>Client Secret</b>.</li>"
        "<li>Set the <b>Ticket Type ID</b> and <b>Priority ID</b>.</li>"
        "<li>Click <b>Test</b>, then <b>Save</b>.</li>"
        "</ol>"

        "<h4>Jira (optional PSA connector)</h4>"
        "<ol>"
        "<li>Choose Jira as the PSA provider.</li>"
        "<li>Enter the Jira base URL, project key, issue type, and an API token.</li>"
        "<li>Click <b>Test</b>, then <b>Save</b>.</li>"
        "</ol>"

        "<h3>Wiki &amp; Docs</h3>"
        "<p>Create a documentation page for every CRITICAL or HIGH finding. The only wiki connector currently shipped is Notion.</p>"

        "<h4>Notion</h4>"
        "<ol>"
        "<li>Go to <a href=\"https://www.notion.so/my-integrations\" target=\"_blank\">notion.so/my-integrations</a> and create a new integration.</li>"
        "<li>Copy the <b>Internal Integration Secret</b> (starts with <code>secret_</code>).</li>"
        "<li>In Arckon, paste it into the Notion <b>Token</b> field.</li>"
        "<li>Choose whether pages are created under a <b>Page</b> or a <b>Database</b>, then paste the corresponding Page ID or Database ID.</li>"
        "<li>For databases, enter the title column name (usually <code>Name</code>).</li>"
        "<li>Share the target page/database with your integration (⋮⋮⋮ menu → Connections → your integration).</li>"
        "<li>Click <b>Test</b>, then <b>Save</b>.</li>"
        "</ol>"

        "<h3>SIEM &amp; Log Management</h3>"
        "<p>Forward findings to a SIEM in real time. Configuration is stored in <code>siem_config.json</code>.</p>"

        "<h4>Splunk (HTTP Event Collector)</h4>"
        "<ol>"
        "<li>In Splunk, enable the HTTP Event Collector and create a new token.</li>"
        "<li>Copy the HEC URL (e.g., <code>https://splunk.example.com:8088</code>) and token.</li>"
        "<li>In Arckon, open the Splunk card, enable it, and paste the URL and token.</li>"
        "<li>Enter the target index (default <code>arckon</code>) and sourcetype (default <code>arckon:finding</code>).</li>"
        "<li>Choose which severities to send (default: <code>critical</code>, <code>high</code>).</li>"
        "<li>Click <b>Test</b>, then <b>Save</b>.</li>"
        "</ol>"

        "<h4>Microsoft Sentinel</h4>"
        "<ol>"
        "<li>Open your Log Analytics workspace in Azure and copy the <b>Workspace ID</b>.</li>"
        "<li>Generate or copy the <b>Primary Key</b> (shared key).</li>"
        "<li>In Arckon, open the Sentinel card, enable it, and paste both values.</li>"
        "<li>Set the <b>Log Type</b> (default <code>ArckonFindings</code>).</li>"
        "<li>Click <b>Test</b>, then <b>Save</b>.</li>"
        "</ol>"

        "<h4>Elastic Security</h4>"
        "<ol>"
        "<li>Get your Elasticsearch endpoint (e.g., <code>https://elasticsearch.example.com:9200</code>) and an API key.</li>"
        "<li>In Arckon, open the Elastic card, enable it, and paste both values.</li>"
        "<li>Enter the target index (default <code>arckon-findings</code>).</li>"
        "<li>Click <b>Test</b>, then <b>Save</b>.</li>"
        "</ol>"

        "<h4>IBM QRadar / Exabeam (syslog)</h4>"
        "<ol>"
        "<li>Enter the syslog host IP or hostname and port.</li>"
        "<li>Select the protocol: <code>tcp</code> for QRadar, <code>udp</code> for Exabeam.</li>"
        "<li>Choose which severities to send.</li>"
        "<li>Click <b>Test</b>, then <b>Save</b>.</li>"
        "</ol>"

        "<h4>Kaseya VSA / BMS / IT Glue</h4>"
        "<ol>"
        "<li>Enter your Kaseya VSA URL and API key to create tickets in VSA.</li>"
        "<li>Optionally enter BMS URL/API key and IT Glue API key + organization ID to sync documentation.</li>"
        "<li>Set the <b>Ticket Queue</b> name.</li>"
        "<li>Click <b>Test</b>, then <b>Save</b>.</li>"
        "</ol>"
    )

    ai_spend = (
        "<p>The <b>AI Spend</b> tab shows token usage and estimated cost across OpenAI, Anthropic, and Google Gemini. "
        "Add read-only provider API keys, then click <b>Fetch Latest</b> to pull usage data into the dashboard.</p>"

        "<h3>Before you start</h3>"
        "<ul>"
        "<li>Provider admin keys are required. Project keys and normal Claude API keys cannot read organization spend.</li>"
        "<li>Arckon stores only the last four characters of each key. The full key is encrypted at rest.</li>"
        "<li>Fetch is rate-limited to once per day per provider unless you use <b>force</b>.</li>"
        "</ul>"

        "<h3>Add an OpenAI spend key</h3>"
        "<ol>"
        "<li>Sign in at <a href=\"https://platform.openai.com/\" target=\"_blank\">platform.openai.com</a>.</li>"
        "<li>Go to <b>Organization Settings → Admin keys</b>.</li>"
        "<li>Create a <b>Read only</b> admin key (starts with <code>sk-admin-...</code>).</li>"
        "<li>In Arckon AI Spend, click <b>Add / Rotate Key</b>.</li>"
        "<li>Select <b>OpenAI</b>, paste the key, add a label, then click <b>Save Key</b>.</li>"
        "<li>Click <b>Fetch Latest</b> to pull the last 7 days of usage.</li>"
        "</ol>"

        "<h3>Add an Anthropic spend key</h3>"
        "<ol>"
        "<li>Sign in at <a href=\"https://console.anthropic.com/\" target=\"_blank\">console.anthropic.com</a>.</li>"
        "<li>Open <b>Settings → Organization</b>.</li>"
        "<li>Create an <b>Admin API key</b> with Usage and Cost access (starts with <code>sk-ant-admin01-...</code>).</li>"
        "<li>In Arckon, add the key under <b>Anthropic</b> and fetch.</li>"
        "</ol>"

        "<h3>Add a Google Gemini spend key</h3>"
        "<ol>"
        "<li>Go to <a href=\"https://aistudio.google.com/app/apikey\" target=\"_blank\">aistudio.google.com/app/apikey</a>.</li>"
        "<li>Create an API key with access to usage/cost data.</li>"
        "<li>In Arckon, add the key under <b>Gemini</b> and fetch.</li>"
        "</ol>"

        "<h3>Reading the dashboard</h3>"
        "<ul>"
        "<li><b>Total cost</b> — billed USD across all configured providers for the selected period.</li>"
        "<li><b>By provider</b> — relative spend bar chart.</li>"
        "<li><b>By model</b> — input, output, and total tokens per model.</li>"
        "<li><b>Daily trend</b> — cost per day over the selected range.</li>"
        "<li><b>By API key / client org</b> — MSP-only breakdowns appear for scoped users.</li>"
        "</ul>"

        "<h3>Troubleshooting</h3>"
        "<ul>"
        "<li><b>“Already fetched today”</b> — Arckon limits fetches to once per day. Click <b>Fetch Latest</b> again and confirm force if you need fresh data.</li>"
        "<li><b>“No spend data yet”</b> — verify the key has admin/read usage permissions, not just model inference permissions.</li>"
        "<li><b>Cost does not match invoice</b> — Arckon shows the usage and cost returned by the provider API at fetch time. Taxes, credits, and tiered pricing may differ from your invoice.</li>"
        "</ul>"
    )

    troubleshoot = (
                    "<h3>Linux install: \"set: illegal option\" or \"set pipefall\" error</h3>"
                    "<p>The install.sh script was created on Windows and has CRLF line endings. "
                    "Bash on Linux sees <code>pipefail\\r</code> as an unknown option and exits immediately. "
                    "Strip the carriage returns before running the script:</p>"
                    "<pre><code>sed -i 's/\\r$//' /tmp/sentinel/install.sh\n"
                    "sudo bash /tmp/sentinel/install.sh --server http://SERVER_IP:7331 --token YOUR_TOKEN</code></pre>"

                    "<h3>Linux install: PEP 668 \"externally managed environment\" error</h3>"
                    "<p>Ubuntu 23.04+ and Debian 12+ block system-wide pip installs by default. "
                    "Add the <code>--break-system-packages</code> flag to bypass this protection, "
                    "or skip pip entirely if the packages are already installed by the system package manager:</p>"
                    "<pre><code># Option A — override the PEP 668 block\n"
                    "sed -i 's/pip install --quiet/pip install --quiet --break-system-packages/g' /tmp/sentinel/install.sh\n\n"
                    "# Option B — skip pip install entirely (use already-installed system packages)\n"
                    "sed -i 's/\"$PYTHON\" -m pip install.*/echo \"skipping pip\"/' /tmp/sentinel/install.sh\n\n"
                    "# Then run the installer\n"
                    "sudo bash /tmp/sentinel/install.sh --server http://SERVER_IP:7331 --token YOUR_TOKEN</code></pre>"

                    "<h3>Linux install: finishes with no /etc/sentinel and no service created</h3>"
                    "<p>The installer exited silently mid-run (usually due to a pip error). "
                    "Skip the script and install manually:</p>"
                    "<pre><code># Copy files\n"
                    "sudo mkdir -p /opt/sentinel\n"
                    "sudo cp /tmp/sentinel/agent.py /opt/sentinel/\n"
                    "sudo cp /tmp/sentinel/storage.py /opt/sentinel/ 2>/dev/null || true\n"
                    "sudo cp -r /tmp/sentinel/checks /opt/sentinel/ 2>/dev/null || true\n"
                    "sudo cp -r /tmp/sentinel/profiles /opt/sentinel/ 2>/dev/null || true\n\n"
                    "# Create config\n"
                    "sudo mkdir -p /etc/sentinel\n"
                    "sudo tee /etc/arckon/agent_config.json &lt;&lt; 'EOF'\n"
                    "{\n"
                    "  \"server\": \"http://SERVER_IP:7331\",\n"
                    "  \"token\": \"YOUR_TOKEN\",\n"
                    "  \"target\": \"/\",\n"
                    "  \"profile\": \"default\",\n"
                    "  \"interval\": 3600\n"
                    "}\n"
                    "EOF\n\n"
                    "# Create systemd service\n"
                    "sudo tee /etc/systemd/system/arckon-agent.service &lt;&lt; 'EOF'\n"
                    "[Unit]\n"
                    "Description=RiskRaven Arckon Agent\n"
                    "After=network-online.target\n\n"
                    "[Service]\n"
                    "Type=simple\n"
                    "ExecStart=/usr/bin/python3 /opt/sentinel/agent.py --config /etc/arckon/agent_config.json --daemon\n"
                    "Restart=on-failure\n"
                    "RestartSec=30\n"
                    "Environment=PYTHONUNBUFFERED=1\n\n"
                    "[Install]\n"
                    "WantedBy=multi-user.target\n"
                    "EOF\n\n"
                    "# Enable and start\n"
                    "sudo systemctl daemon-reload\n"
                    "sudo systemctl enable sentinel-agent\n"
                    "sudo systemctl start sentinel-agent\n"
                    "sudo systemctl status sentinel-agent</code></pre>"

                    "<h3>Agent not connecting</h3>"
                    "<ul>"
                    "<li>Check the server is reachable: <code>curl http://SERVER_IP:7331/health</code> — should return status ok</li>"
                    "<li>Verify the token matches: agent uses --token, server reads agent_token.txt or SENTINEL_AGENT_TOKEN env var. If agent_token.txt does not exist, all tokens are accepted.</li>"
                    "<li>Check agent logs: <code>sudo journalctl -u sentinel-agent -n 50</code> (Linux) or <code>/var/log/sentinel-agent.log</code> (macOS)</li>"
                    "<li>Agent retries every 5 minutes on failure — wait one retry cycle after fixing</li>"
                    "</ul>"

                    "<h3>Device not appearing in Command Center</h3>"
                    "<ul>"
                    "<li>Agent must successfully complete one scan and POST to /api/agent/report</li>"
                    "<li>Check logs for \"Delivered report\" message</li>"
                    "<li>Confirm device registered: <code>curl http://SERVER_IP:7331/api/agents</code> — device should appear in this list</li>"
                    "<li>Trigger manual retry: <code>sudo systemctl restart sentinel-agent</code> (Linux) or restart the service</li>"
                    "</ul>"

                    "<h3>Command Center shows \"Device not found\" when clicking a device</h3>"
                    "<p>Usually caused by a stale server instance running old code in another terminal tab. "
                    "Check for multiple Python processes serving on port 7331:</p>"
                    "<pre><code># Linux / macOS\n"
                    "lsof -i :7331\n\n"
                    "# Windows (PowerShell)\n"
                    "Get-NetTCPConnection -LocalPort 7331</code></pre>"
                    "<p>Kill all instances and start a fresh one. Only one server process should be running at a time.</p>"

                    "<h3>Windows: server only reachable on localhost (not on network IP)</h3>"
                    "<p>Windows Firewall blocks inbound connections on port 7331 by default. "
                    "Run this once in PowerShell as Administrator:</p>"
                    "<pre><code>New-NetFirewallRule -DisplayName \"Sentinel Server\" -Direction Inbound -Protocol TCP -LocalPort 7331 -Action Allow</code></pre>"
                    "<p>After adding the rule, the dashboard will be accessible at <code>http://YOUR_IP:7331</code> from any device on the network.</p>"

                    "<h3>Devices not appearing — \"attempt to write a readonly database\"</h3>"
                    "<p>This happens when the server was installed with <code>sudo git clone</code> but is running "
                    "as a normal user. The <code>output/</code> directory is owned by root so the server cannot "
                    "write the device database. Fix:</p>"
                    "<pre><code>sudo chown -R $(whoami) /opt/sentinel/output\n\n"
                    "# Then restart the server\n"
                    "pkill -f server.py\n"
                    "nohup /opt/sentinel/venv/bin/python /opt/sentinel/server.py --no-browser > /tmp/sentinel-server.log 2>&1 &</code></pre>"
                    "<p>Devices will appear within 5 minutes as agents complete their next retry cycle.</p>"

                    "<h3>\"sudo git pull\" gives permission denied</h3>"
                    "<p>If the repo was cloned with <code>sudo git clone</code>, files are owned by root. "
                    "Running <code>git pull</code> as your regular user fails. Fix by taking ownership:</p>"
                    "<pre><code>sudo chown -R $(whoami) /opt/sentinel\n"
                    "git -C /opt/sentinel pull</code></pre>"

                    "<h3>Windows: \"git pull\" says already up to date but changes are missing</h3>"
                    "<p>The Windows machine is likely cloned from a different remote than where updates are pushed. "
                    "Check which remote it is tracking:</p>"
                    "<pre><code>cd C:\\Sentinel\n"
                    "git remote -v</code></pre>"
                    "<p>If it shows <code>audit-forge/mark-sentinel.git</code> but your updates go to "
                    "<code>keithferg2018/hash-ai-remediation.git</code>, add the correct remote and pull from it:</p>"
                    "<pre><code>git config --global credential.helper store\n"
                    "git remote add private https://github.com/keithferg2018/hash-ai-remediation.git\n"
                    "git fetch private\n"
                    "# Git will prompt for your PAT on first fetch and store it via credential.helper\n"
                    "git merge private/main</code></pre>"

                    "<h3>Windows: \"error: unknown switch C\" when running git</h3>"
                    "<p>Windows Git does not support the <code>-C</code> flag used to run git in another directory. "
                    "Use <code>cd</code> to enter the directory first, then run git commands:</p>"
                    "<pre><code>cd C:\\Sentinel\n"
                    "git remote -v\n"
                    "git pull</code></pre>"

                    "<h3>Windows: \"your local changes would be overwritten by merge\"</h3>"
                    "<p>The Windows machine has uncommitted local changes that conflict with the incoming merge. "
                    "Stash the changes first, then merge:</p>"
                    "<pre><code>cd C:\\Sentinel\n"
                    "git stash\n"
                    "git merge private/main</code></pre>"
                    "<p>The stash saves your local changes aside. After the merge the updated files are live. "
                    "Run <code>git stash pop</code> only if you need to recover the local edits — "
                    "in most cases the merged version is what you want.</p>"

                    "<h3>Bundle download fails</h3>"
                    "<ul>"
                    "<li>macOS: do not use --overwrite flag, BSD tar does not support it</li>"
                    "<li>Python version error: ensure <code>python3 --version</code> is 3.11 or later</li>"
                    "<li>Permission denied: use sudo for install.sh; use \"Run as Administrator\" for install.ps1</li>"
                    "</ul>"
                    )

    # pass / fail lists helper
    def _make_list(md_text: str) -> str:
        if not md_text:
            return '<div class="muted">No criteria provided.</div>'
        # simple split on lines that look like list items
        lines = [ln.strip('-* ').strip() for ln in md_text.splitlines() if ln.strip()]
        if not lines:
            return '<div class="muted">No criteria provided.</div>'
        return '<ul>' + ''.join(f'<li>{_escape(line)}</li>' for line in lines) + '</ul>'

    # build check catalog HTML
    def render_catalog_category(cat_id: str, items: List[Dict[str, str]]) -> str:
        parts = []
        for itm in items:
            cid = _escape(itm['id'])
            title = _escape(itm['title'])
            sev = itm.get('severity', '')
            parts.append(f'<div class="check-card" data-check="{cid}">')
            parts.append('<div class="check-hdr" onclick="toggleCard(this)">')
            parts.append(f'<div class="check-id">{cid}</div>')
            parts.append(f'<div class="check-title">{title}</div>')
            parts.append(badge_for(sev))
            parts.append('<div style="flex:1"></div>')
            parts.append('<div class="chev">▶</div>')
            parts.append('</div>')
            parts.append('<div class="check-body">')
            parts.append('<div class="plain"><strong>Plain English</strong><div class="plain-body">')
            parts.append(f'{_escape(itm.get("smb", ""))}</div></div>')
            parts.append('<div class="pf-grid">')
            parts.append('<div><strong>PASS Criteria</strong>' + _make_list(itm.get('pass', '')) + '</div>')
            parts.append('<div><strong>FAIL Criteria</strong>' + _make_list(itm.get('fail', '')) + '</div>')
            parts.append('</div>')
            rem = itm.get('remediation', '')
            if rem:
                parts.append('<div class="rem"><strong>Remediation</strong>')
                parts.append(f'<pre><code>{_escape(rem)}</code></pre>')
                parts.append('<button class="copy-btn" onclick="copySiblingCode(this)">Copy</button>')
                parts.append('</div>')
            parts.append('</div>')  # body
            parts.append('</div>')  # card
        return '\n'.join(parts)

    def render_catalog() -> str:
        if not checks:
            return '<p class="muted">No checks found in checks/ (AI-*.md)</p>'
        parts = []
        # order categories
        cats = []
        for c in cat_order:
            if c in checks:
                cats.append(c)
        for c in sorted(checks.keys()):
            if c not in cats:
                cats.append(c)
        for c in cats:
            items = checks.get(c, [])
            parts.append(f'<div class="cat" id="cat-{_escape(c)}"><h3>{_escape(c)}</h3>')
            parts.append(render_catalog_category(c, items))
            parts.append('</div>')
        return '\n'.join(parts)

    catalog_html = render_catalog()

    # assemble main HTML
    html_parts = [
        '<!doctype html>',
        '<html lang="en">',
        '<head>',
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        '<title>RiskRaven Arckon — Academy</title>',
        '<style>',
        '/* Sentinel dark theme (self-contained) */',
        'html,body{height:100%;}',
        'body{margin:0;background:#0d1117;color:#c9d1d9;font-family:-apple-system,BlinkMacSystemFont,\'Segoe UI\',sans-serif}',
        '.container{display:flex;height:100vh;overflow:hidden}',
        '.sidebar{width:260px;background:#161b22;border-right:1px solid #21262d;padding:20px;overflow:auto}',
        '.brand{font-weight:800;color:#e6edf3;letter-spacing:1px}',
        '.brand-sub{font-size:12px;color:#8b949e;margin-top:4px}',
        '.search{margin-top:16px}',
        '.search input{width:100%;padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9}',
        '.nav{margin-top:18px}',
        '.nav a{display:block;padding:8px 6px;color:#8b949e;text-decoration:none;border-radius:6px}',
        '.nav a.active{background:#0b1116;color:#58a6ff}',
        '.nav a:hover{background:#0b1116;color:#58a6ff}',
        '.main{flex:1;overflow:auto;padding:36px 48px}',
        '.content{max-width:860px;margin:0 auto}',
        '.doc-section{margin-bottom:40px}',
        '.doc-section h2{color:#e6edf3;margin-bottom:12px}',
        '.muted{color:#8b949e}',
        'pre{background:#0d1117;border:1px solid #21262d;padding:12px;border-radius:6px;color:#c9d1d9;overflow:auto}',
        '.pf-grid{display:flex;gap:20px}',
        '.check-card{border:1px solid #21262d;background:#0d1117;border-radius:8px;margin:10px 0;overflow:hidden}',
        '.check-hdr{display:flex;align-items:center;gap:12px;padding:10px 14px;cursor:pointer}',
        '.check-id{font-family:monospace;color:#8b949e;font-size:12px}',
        '.check-title{font-weight:600;color:#c9d1d9}',
        '.check-body{display:none;padding:12px 14px;border-top:1px solid #21262d;color:#8b949e}',
        '.check-body .plain{background:#161b22;padding:10px;border-radius:6px;margin-bottom:10px}',
        '.sev{font-size:11px;font-weight:700;padding:4px 8px;border-radius:6px}',
        '.sev.critical{background:#3d1212;color:#f85149;border:1px solid #f85149}',
        '.sev.high{background:#3d1f00;color:#f0883e;border:1px solid #f0883e}',
        '.sev.medium{background:#2d2000;color:#d29922;border:1px solid #d29922}',
        '.sev.low{background:#0d1f3d;color:#58a6ff;border:1px solid #58a6ff}',
        '.copy-btn{margin-top:8px;background:#161b22;border:1px solid #30363d;color:#58a6ff;padding:6px 10px;border-radius:6px;cursor:pointer}',
        '.plain-body{margin-top:8px}',
        '.toc-legend{font-size:12px;color:#8b949e;margin-top:6px}',
        '.search-empty{color:#484f58;padding:12px;text-align:center}',
        '/* responsive */',
        '@media (max-width:900px){.sidebar{display:none}.container{padding:0}}',
        '</style>',
        '</head>',
        '<body>',
        '<div class="container">',
        '<aside class="sidebar">',
        '<div class="brand">RISKRAVEN ARCKON</div>',
        '<div class="brand-sub">Academy</div>',
        '<div class="search"><input id="search" placeholder="Search sections or checks…" /></div>',
        '<nav class="nav" id="nav">'
    ]

    # Look up the human-readable title for the requested page
    page_title = dict(nav_items).get(requested, 'Overview')

    for sid, title in nav_items:
        active = ' active' if sid == requested else ''
        html_parts.append(f'<a href="/academy/{_escape(sid)}" class="{active.strip()}">{_escape(title)}</a>')

    # Build single-page content for the requested section
    section_content = {
        'overview': overview,
        'prereqs': prereqs,
        'macos': macos,
        'windows': windows,
        'linux': linux,
        'docker': docker,
        'first-scan': first_scan,
        'profiles': profiles,
        'severity': severity,
        'status': status,
        'tabs': tabs,
        'command': command_center,
        'agent-registry': agent_registry,
        'tenant-isolation': tenant_isolation,
        'mcp-security': mcp_security,
        'customer-lifecycle': customer_lifecycle,
        'settings': settings,
        'templates': templates,
        'alerts': alerts,
        'protected-files': protected_files,
        'protected-cloud-assets': protected_cloud_assets,
        'etmf-completeness': etmf_completeness,
        'model-monitoring': model_monitoring,
        'data-provenance': data_provenance_academy,
        'siem-tools': siem_tools,
        'ai-spend': ai_spend,
        'catalog': catalog_html,
        'troubleshoot': troubleshoot,
    }

    html_parts.extend([
        '</nav>',
        '<div class="toc-legend">Tip: start typing to filter the left nav</div>',
        '</aside>',
        '<main class="main">',
        '<div class="content">',
    ])

    if requested.startswith('cat-'):
        cat_id = requested[4:]
        cat_title = f'Catalog: {cat_id}'
        cat_items = checks.get(cat_id, [])
        if not cat_items:
            html_parts.append(section_html(requested, cat_title, '<p class="muted">No checks found for this category.</p>'))
        else:
            cat_body = render_catalog_category(cat_id, cat_items)
            html_parts.append(f'<section id="{_escape(requested)}" class="doc-section"><h2>{_escape(cat_title)}</h2>{cat_body}</section>')
    else:
        content = section_content.get(requested, overview)
        html_parts.append(section_html(requested, page_title, content))

    html_parts.extend([
        '<hr style="border:none;border-top:1px solid #21262d;margin:30px 0">',
        '<footer class="muted">Generated by RiskRaven Arckon — Academy</footer>',
        '</div>',
        '</main>',
        '</div>',
        '<script>',
        '/* Client-side: search, copy, toggle */',
        'const nav = document.getElementById("nav");',
        'const links = Array.from(nav.querySelectorAll("a"));',
        'const search = document.getElementById("search");',
        'search.addEventListener("input", (e)=>{',
        '  const q = e.target.value.toLowerCase().trim();',
        '  let shown=0;',
        '  links.forEach(a=>{',
        '    const t = a.textContent.toLowerCase();',
        '    if(!q || t.includes(q)) { a.style.display="block"; shown++; } else { a.style.display="none"; }',
        '  });',
        '  if(!shown) { if(!document.getElementById("empty-note")) { const el=document.createElement("div"); el.id="empty-note"; el.className="search-empty"; el.textContent="No results"; nav.appendChild(el);} } else { const ex=document.getElementById("empty-note"); if(ex) ex.remove(); }',
        '});',
        '// toggle cards',
        'function toggleCard(el){const card=el.closest(".check-card"); const body=card.querySelector(".check-body"); const chev=el.querySelector(".chev"); if(body.style.display==="block"){ body.style.display="none"; if(chev) chev.textContent="▶" } else { body.style.display="block"; if(chev) chev.textContent="▼" }}',
        '// copy button',
        'function copySiblingCode(btn){ try{ const pre = btn.previousElementSibling; const code = pre && pre.textContent; if(!code) return; navigator.clipboard.writeText(code); btn.textContent="Copied"; setTimeout(()=>btn.textContent="Copy",1200);}catch(e){console.warn(e)} }',
        '// copy overlay for any <pre> (non-catalog codeblocks)',
        'document.querySelectorAll("pre").forEach(p=>{ const b=document.createElement("button"); b.className="copy-btn"; b.textContent="Copy"; b.style.cssText="float:right;margin:-6px 0 6px;"; b.onclick=()=>{ navigator.clipboard.writeText(p.textContent); b.textContent="Copied"; setTimeout(()=>b.textContent="Copy",1200); }; p.parentNode.insertBefore(b,p.nextSibling); });',
        '</script>',
        '</body>',
        '</html>'
    ])

    return '\n'.join(html_parts).encode('utf-8')
