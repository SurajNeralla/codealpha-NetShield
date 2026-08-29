import os
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()

class SystemSettings(db.Model):
    __tablename__ = 'system_settings'
    id = db.Column(db.Integer, primary_key=True)
    suricata_log_path = db.Column(db.String(255), nullable=False, default='C:\\Program Files\\Suricata\\log\\eve.json')
    monitoring_enabled = db.Column(db.Boolean, nullable=False, default=False)
    demo_mode = db.Column(db.Boolean, nullable=False, default=True)

    def to_dict(self):
        return {
            'id': self.id,
            'suricata_log_path': self.suricata_log_path,
            'monitoring_enabled': self.monitoring_enabled,
            'demo_mode': self.demo_mode
        }

class Rule(db.Model):
    __tablename__ = 'rules'
    id = db.Column(db.Integer, primary_key=True)
    rule_id = db.Column(db.String(50), unique=True, nullable=False)
    name = db.Column(db.String(100), nullable=False)
    category = db.Column(db.String(100), nullable=False)
    severity = db.Column(db.String(20), nullable=False)  # Critical, High, Medium, Low
    protocol = db.Column(db.String(10), nullable=False)
    condition = db.Column(db.Text, nullable=False)
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    action = db.Column(db.String(50), nullable=False, default='Alert')

    def to_dict(self):
        return {
            'id': self.id,
            'rule_id': self.rule_id,
            'name': self.name,
            'category': self.category,
            'severity': self.severity,
            'protocol': self.protocol,
            'condition': self.condition,
            'enabled': self.enabled,
            'action': self.action
        }

class Alert(db.Model):
    __tablename__ = 'alerts'
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.String(30), nullable=False)
    signature = db.Column(db.String(255), nullable=False)
    rule_id = db.Column(db.String(50), db.ForeignKey('rules.rule_id'), nullable=True)
    severity = db.Column(db.String(20), nullable=False)  # Critical, High, Medium, Low
    category = db.Column(db.String(100), nullable=False)
    source_ip = db.Column(db.String(45), nullable=False)
    destination_ip = db.Column(db.String(45), nullable=False)
    source_port = db.Column(db.Integer, nullable=True)
    destination_port = db.Column(db.Integer, nullable=True)
    protocol = db.Column(db.String(10), nullable=False)
    description = db.Column(db.Text, nullable=True)
    status = db.Column(db.String(20), nullable=False, default='New')  # New, Investigating, Resolved, False Positive
    mode = db.Column(db.String(20), nullable=False, default='SIMULATED')  # REAL, SIMULATED

    def to_dict(self):
        return {
            'id': self.id,
            'timestamp': self.timestamp,
            'signature': self.signature,
            'rule_id': self.rule_id,
            'severity': self.severity,
            'category': self.category,
            'source_ip': self.source_ip,
            'destination_ip': self.destination_ip,
            'source_port': self.source_port,
            'destination_port': self.destination_port,
            'protocol': self.protocol,
            'description': self.description,
            'status': self.status,
            'mode': self.mode
        }

class Blocklist(db.Model):
    __tablename__ = 'blocklist'
    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(45), unique=True, nullable=False)
    reason = db.Column(db.String(255), nullable=False)
    severity = db.Column(db.String(20), nullable=False)
    created_at = db.Column(db.String(30), nullable=False)
    status = db.Column(db.String(20), nullable=False, default='Blocked')
    mode = db.Column(db.String(20), nullable=False, default='SIMULATED')  # REAL, SIMULATED

    def to_dict(self):
        return {
            'id': self.id,
            'ip_address': self.ip_address,
            'reason': self.reason,
            'severity': self.severity,
            'created_at': self.created_at,
            'status': self.status,
            'mode': self.mode
        }

def init_db(app):
    db.init_app(app)
    with app.app_context():
        # Check if database is empty or not created
        db_path = app.config['SQLALCHEMY_DATABASE_URI'].replace('sqlite:///', '')
        db_dir = os.path.dirname(db_path)
        if db_dir and not os.path.exists(db_dir):
            os.makedirs(db_dir, exist_ok=True)
            
        # Create tables
        db.create_all()
        
        # Seed settings if empty
        if not SystemSettings.query.first():
            settings = SystemSettings(
                suricata_log_path='C:\\Program Files\\Suricata\\log\\eve.json',
                monitoring_enabled=False,
                demo_mode=True
            )
            db.session.add(settings)
            db.session.commit()

        # Seed rules if empty
        if not Rule.query.first():
            # Load default rules
            schema_path = os.path.join(os.path.dirname(__file__), 'schema.sql')
            if os.path.exists(schema_path):
                with open(schema_path, 'r') as f:
                    sql_content = f.read()
                # Run the queries to insert seed data
                connection = db.engine.raw_connection()
                cursor = connection.cursor()
                try:
                    # Execute SQL script (specifically filtering INSERT statements for seed rules)
                    # To be clean, we can just insert them programmatically.
                    seed_rules = [
                        Rule(rule_id='SID-1001', name='Suspicious Port Scan', category='Reconnaissance', severity='High', protocol='TCP', condition='Threshold: 10 connections in 5 seconds', enabled=True, action='Alert'),
                        Rule(rule_id='SID-1002', name='Possible SQL Injection Attempt', category='Web Attacks', severity='Critical', protocol='TCP', condition='Pattern: UNION SELECT or OR 1=1', enabled=True, action='Alert'),
                        Rule(rule_id='SID-1003', name='Unusual DNS Request Pattern', category='DNS Anomalies', severity='Medium', protocol='UDP', condition='Pattern: High volume of NXDOMAIN responses', enabled=True, action='Alert'),
                        Rule(rule_id='SID-1004', name='Multiple Authentication Failures', category='Authentication Attacks', severity='High', protocol='TCP', condition='Threshold: 5 failed logins in 1 minute', enabled=True, action='Alert'),
                        Rule(rule_id='SID-1005', name='Malware Signature Match', category='Malware Indicators', severity='Critical', protocol='TCP', condition='Pattern: EICAR signature or C2 IP match', enabled=True, action='Alert'),
                        Rule(rule_id='SID-1006', name='Unusual Network Traffic', category='Policy Violations', severity='Low', protocol='TCP', condition='Outbound connection on non-standard port', enabled=True, action='Alert'),
                        Rule(rule_id='SID-1007', name='Suspicious DNS TXT Query', category='DNS Anomalies', severity='Medium', protocol='UDP', condition='Query size exceeds 512 bytes', enabled=True, action='Alert'),
                        Rule(rule_id='SID-1008', name='Suspicious HTTP Request Header', category='Web Attacks', severity='Medium', protocol='TCP', condition='User-Agent matches known scanning tool', enabled=True, action='Alert'),
                    ]
                    for r in seed_rules:
                        db.session.add(r)
                    db.session.commit()
                except Exception as e:
                    db.session.rollback()
                    print(f"Error seeding rules: {e}")
                finally:
                    cursor.close()
                    connection.close()
