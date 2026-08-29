-- NetShield IDS Schema
-- SQLite schema definition

-- System Settings
CREATE TABLE IF NOT EXISTS system_settings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    suricata_log_path TEXT NOT NULL,
    monitoring_enabled BOOLEAN NOT NULL DEFAULT 0,
    demo_mode BOOLEAN NOT NULL DEFAULT 1
);

-- Default Settings Insert
INSERT INTO system_settings (id, suricata_log_path, monitoring_enabled, demo_mode)
VALUES (1, 'C:\Program Files\Suricata\log\eve.json', 0, 1)
ON CONFLICT(id) DO NOTHING;

-- Detection Rules
CREATE TABLE IF NOT EXISTS rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    protocol TEXT NOT NULL,
    condition TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT 1,
    action TEXT NOT NULL DEFAULT 'Alert'
);

-- Seed Rules
INSERT OR IGNORE INTO rules (rule_id, name, category, severity, protocol, condition, enabled, action) VALUES
('SID-1001', 'Suspicious Port Scan', 'Reconnaissance', 'High', 'TCP', 'Threshold: 10 connections in 5 seconds', 1, 'Alert'),
('SID-1002', 'Possible SQL Injection Attempt', 'Web Attacks', 'Critical', 'TCP', 'Pattern: UNION SELECT or OR 1=1', 1, 'Alert'),
('SID-1003', 'Unusual DNS Request Pattern', 'DNS Anomalies', 'Medium', 'UDP', 'Pattern: High volume of NXDOMAIN responses', 1, 'Alert'),
('SID-1004', 'Multiple Authentication Failures', 'Authentication Attacks', 'High', 'TCP', 'Threshold: 5 failed logins in 1 minute', 1, 'Alert'),
('SID-1005', 'Malware Signature Match', 'Malware Indicators', 'Critical', 'TCP', 'Pattern: EICAR signature or C2 IP match', 1, 'Alert'),
('SID-1006', 'Unusual Network Traffic', 'Policy Violations', 'Low', 'TCP', 'Outbound connection on non-standard port', 1, 'Alert'),
('SID-1007', 'Suspicious DNS TXT Query', 'DNS Anomalies', 'Medium', 'UDP', 'Query size exceeds 512 bytes', 1, 'Alert'),
('SID-1008', 'Suspicious HTTP Request Header', 'Web Attacks', 'Medium', 'TCP', 'User-Agent matches known scanning tool', 1, 'Alert');

-- Alerts
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    signature TEXT NOT NULL,
    rule_id TEXT,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    destination_ip TEXT NOT NULL,
    source_port INTEGER,
    destination_port INTEGER,
    protocol TEXT NOT NULL,
    description TEXT,
    status TEXT NOT NULL DEFAULT 'New',
    mode TEXT NOT NULL DEFAULT 'SIMULATED',
    FOREIGN KEY(rule_id) REFERENCES rules(rule_id)
);

-- Blocklist
CREATE TABLE IF NOT EXISTS blocklist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address TEXT UNIQUE NOT NULL,
    reason TEXT NOT NULL,
    severity TEXT NOT NULL,
    created_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Blocked',
    mode TEXT NOT NULL DEFAULT 'SIMULATED'
);
