# NetShield IDS - Network Intrusion Detection & Monitoring System

NetShield IDS is a clean, professional, fully functional Network Intrusion Detection & Monitoring System designed for Security Operations Center (SOC) operations. It is built as a defensive security demonstration for a college cybersecurity assignment (**Task 4: Network Intrusion Detection System**).

NetShield monitors local network traffic in real-time by integrating directly with **Suricata IDS**, parsing its event logs (`eve.json`), classifying threat levels, logging containment block actions, and visualizing attack statistics on a high-fidelity dark-themed dashboard. If Suricata is not installed, the platform offers an interactive **Demo Mode** that streams simulated events (like SQL injections, port scans, and authentication failures) to demonstrate full SOC workflows in a lab environment.

---

## 1. Project Objectives
* **Suricata Integration:** Dynamically inspects and parses the standard line-delimited EVE JSON output format.
* **Alert Rule-Matching:** Translates signatures, matches protocols, and maps severity indices (Critical, High, Medium, Low).
* **Defensive Containment:** Provides administrative simulated blocklists to isolate malicious source IPs.
* **SOC Visualizations:** Integrates interactive Chart.js widgets and a CSS hub-and-spoke threat topology map.
* **Incident Reports:** Compiles analytical assessment history into downloadable PDF, HTML, and JSON formats.

---

## 2. System Architecture
```text
Network Traffic
      │
      ▼
  Suricata IDS  <--- [Enabled Signatures & Rules]
      │
      ▼
eve.json / Alert Logs
      │
      ▼
Python Log Parser  <--- [Background Offset Pointer]
      │
      ▼
Alert Processing Engine
      ├── Severity Classification (Critical=4, High=3, Medium=2, Low=1)
      ├── Rule Matching
      ├── IP Containment Verification
      └── Response Mitigation Engine
      │
      ▼
SQLite Local Database  <--- [Stores Settings, Alerts, Rules, Blocklist]
      │
      ▼
Flask Backend Server
      │
      ▼
NetShield SOC Dashboard  <--- [Polled Client app.js + Chart.js]
```

---

## 3. Technology Stack
* **IDS Engine:** Suricata NIDS (external engine dependency)
* **Backend Framework:** Python 3 + Flask + Flask-SQLAlchemy
* **Local Database:** SQLite 3 (local file persistence)
* **Document Builder:** ReportLab (automated PDF compiler)
* **Frontend Design:** Semantic HTML5 + Vanilla CSS3 (Professional SOC Dark Theme)
* **Charting Engine:** Chart.js 4+

---

## 4. Directory Structure
```text
netshield-ids/
│
├── app.py                  # Flask Application entrypoint & worker threads
├── requirements.txt        # Python dependency packages
├── README.md               # Setup and configuration documentation
│
├── ids/                    # IDS Core Engines
│   ├── __init__.py
│   ├── suricata_parser.py  # eve.json offset log parser
│   ├── alert_engine.py     # Severity mapper & database storer
│   ├── rule_engine.py      # Custom rule creator & database manager
│   ├── response_engine.py  # Simulated IP block & status controls
│   └── demo_engine.py      # Simulated traffic stream generator
│
├── database/               # Database Integration
│   ├── database.py         # SQLAlchemy schemas and DB initializers
│   └── schema.sql          # Base tables DDL setup and seed rules
│
├── reports/                # Document Compiler
│   ├── pdf_report.py       # ReportLab PDF format templates
│   └── report_generator.py # Analytics queries aggregator
│
├── sample_data/            # Simulation Dataset
│   └── demo_alerts.json    # Safe predefined threat signatures
│
├── templates/              # HTML Pages
│   ├── base.html           # Sidebar layout & navigation wrapper
│   ├── dashboard.html      # SOC Metrics counters, mini charts, threat map
│   ├── alerts.html         # Live alerts logs grid with filters
│   ├── network.html        # Detailed network statistics (PPS, volumes)
│   ├── rules.html          # Rule catalogs & custom rule creation form
│   ├── blocklist.html      # Isolated host IPs and unblock commands
│   ├── threat_map.html     # Expanded SVG hub-and-spoke visual overlays
│   ├── reports.html        # Preview assessment card & export controls
│   ├── health.html         # Component checks & diagnostics table
│   ├── documentation.html  # Educational guide explaining IDS concepts
│   ├── settings.html       # Path configure panel & Demo Mode toggles
│   └── report_print.html   # Browser print-friendly layout
│
└── static/                 # Static Assets
    ├── css/
    │   └── style.css       # SOC theme styles, animations & media queries
    └── js/
        └── app.js          # Polling services, charts hooks & interactive forms
```

---

## 5. Installation & Setup

### Prerequisites
* Python 3.8+ installed on the host system.
* Web browser (Chrome, Edge, Firefox).

### Setup Instructions
1. **Clone or copy** the workspace directory:
   ```bash
   cd netshield-ids
   ```
2. **Install requirements:**
   ```bash
   pip install -r requirements.txt
   ```
3. **Start the application:**
   ```bash
   python app.py
   ```
4. **Access the SOC Interface:**
   Open your browser and navigate to `http://127.0.0.1:5000/`.

---

## 6. Suricata Integration Guide
To hook NetShield to a real Suricata installation:

1. **Install Suricata** on your local machine:
   * **Windows:** Download the installer from the official website and run it. The default installation path is usually `C:\Program Files\Suricata\`.
   * **Ubuntu/Debian:** `sudo apt-get install suricata`
2. **Configure logging:**
   Open your `suricata.yaml` config file, verify that `eve-log` is enabled, and that the format specifies `json` outputs:
   ```yaml
   outputs:
     - eve-log:
         enabled: yes
         filetype: regular
         filename: eve.json
         types:
           - alert
   ```
3. **Run Suricata:**
   Start the service on your interface:
   ```bash
   # Windows Command Prompt
   "C:\Program Files\Suricata\suricata.exe" -c "C:\Program Files\Suricata\suricata.yaml" -i 192.168.1.10
   ```
4. **Link NetShield:**
   Navigate to **Settings** in the NetShield sidebar, enter your Suricata `eve.json` path (e.g. `C:\Program Files\Suricata\log\eve.json`), uncheck **Enable Demonstration Mode**, and click **Save Configuration**.
   * When you toggle **Start Monitoring**, NetShield will begin parsing Suricata alerts in real-time.

---

## 7. Demonstration Mode (Lab Guide)
For college labs where Suricata is not running:

1. Go to **Settings** in the sidebar, ensure **Enable Demonstration Mode** is checked, and click **Save Configuration**.
2. Go to the **Dashboard** page and click **Start Demonstration**.
3. The banner will indicate "DEMONSTRATION RUN ACTIVE" and start streaming safe simulated alerts (every 5 seconds).
4. **Simulate Host Isolation:**
   * Go to **Live Alerts**, click **Audit** on a high-severity alert.
   * View details, change status to "Investigating", and click **Block Source IP**.
   * Go to **Blocklist** page to verify the attacker IP is isolated.
   * Verify that the **Threat Map** renders a red dashed border and a warning icon around the isolated host node.
5. **Create Custom Rule:**
   * Go to **Detection Rules** page.
   * Add a new rule (e.g., Name: `SQL Injection Probing`, Severity: `Critical`, Protocol: `HTTP`, Condition: `content: "SELECT FROM"`).
   * Submit the form. Notice it receives a new signature ID (`SID-2001`).
   * NetShield's simulation engine will now automatically include this custom rule in its background alert stream! You will see alerts matching `SID-2001` appear on the timeline.
6. **Download Reports:**
   * Go to **Reports** page.
   * Click **Generate PDF Assessment** to fetch a polished PDF report displaying custom tables, metrics, timeline, and mitigation strategies.
   * Click **Preview HTML Report** to launch a browser print-ready page.

---

## 8. Safety & Compliance Constraints
* **Defensive Only:** This platform is strictly a defensive analytics tool. It contains no vulnerability exploitation scripts, scanner engines, malware payloads, or command execution utilities.
* **Containment Scopes:** IP blocks are restricted strictly to NetShield's internal database table. No adjustments are written to the host computer's actual system firewall (Windows Firewall / iptables).
