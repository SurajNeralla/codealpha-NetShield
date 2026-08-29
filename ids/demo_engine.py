import os
import json
import random
import datetime
from database.database import db, Rule
from ids.alert_engine import process_incoming_alert

def load_demo_alerts():
    """
    Loads safe pre-configured alert definitions from demo_alerts.json.
    """
    json_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'sample_data', 'demo_alerts.json')
    if not os.path.exists(json_path):
        return []
    with open(json_path, 'r') as f:
        return json.load(f)

def trigger_next_simulated_alert(app):
    """
    Picks a random alert, randomizes details, and saves it.
    Uses app context.
    """
    samples = load_demo_alerts()
    if not samples:
        return None
        
    with app.app_context():
        # Read active custom rules from db to optionally trigger custom rules!
        # If the user created a custom rule, we can randomly trigger a simulated event for it.
        # This makes custom rules feel interactive.
        custom_rules = Rule.query.filter_by(enabled=True).all()
        
        # 30% chance to trigger a custom rule if available, otherwise trigger standard rules
        if custom_rules and random.random() < 0.3:
            selected_rule = random.choice(custom_rules)
            # Create a mock alert for this rule
            # Determine mock details
            src_ip = f"192.168.1.{random.randint(10, 254)}"
            dest_ip = "192.168.1.10" if selected_rule.protocol in ['TCP', 'HTTP'] else "8.8.8.8"
            src_port = random.randint(1024, 65535)
            dest_port = 80 if selected_rule.protocol == 'HTTP' else (53 if selected_rule.protocol == 'DNS' else random.randint(20, 1024))
            
            alert_payload = {
                "signature": selected_rule.name,
                "rule_id": selected_rule.rule_id,
                "severity": selected_rule.severity,
                "category": selected_rule.category,
                "source_ip": src_ip,
                "destination_ip": dest_ip,
                "source_port": src_port,
                "destination_port": dest_port,
                "protocol": selected_rule.protocol,
                "description": f"Rule match for custom rule '{selected_rule.name}' with condition: {selected_rule.condition}.",
                "mode": "SIMULATED"
            }
        else:
            # Trigger standard alerts
            alert_payload = random.choice(samples).copy()
            # Randomize last octet of IP slightly to simulate different attackers
            src_parts = alert_payload["source_ip"].split('.')
            if len(src_parts) == 4:
                # Randomize the last octet or keep it consistent for some IPs
                if alert_payload["signature"] == "Possible SQL Injection Attempt":
                    # Keep SQL injector IP standard or slightly randomized
                    src_parts[3] = str(random.choice([45, 46, 47]))
                elif alert_payload["signature"] == "Suspicious Port Scan Detected":
                    src_parts[3] = str(random.choice([52, 53, 54]))
                else:
                    src_parts[3] = str(random.randint(2, 254))
                alert_payload["source_ip"] = '.'.join(src_parts)
                
            # Randomize ports
            alert_payload["source_port"] = random.randint(1024, 65535)
            alert_payload["timestamp"] = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
            alert_payload["mode"] = "SIMULATED"
            
        # Log via Alert Engine
        return process_incoming_alert(app, alert_payload)
