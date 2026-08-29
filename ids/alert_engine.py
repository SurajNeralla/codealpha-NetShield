import datetime
from database.database import db, Alert, Blocklist

def get_severity_score(severity):
    """
    Translates severity label into a numeric rating:
    Critical = 4, High = 3, Medium = 2, Low = 1.
    """
    severity_lower = str(severity).lower()
    if severity_lower == 'critical':
        return 4
    elif severity_lower == 'high':
        return 3
    elif severity_lower == 'medium':
        return 2
    elif severity_lower == 'low':
        return 1
    return 1

def process_incoming_alert(app, alert_data):
    """
    Takes a raw alert event dictionary, processes its parameters,
    cross-references the blocklist, and logs it to the database.
    Running under Flask app context is required.
    """
    with app.app_context():
        # Validate/clean severity levels
        raw_sev = alert_data.get('severity', 'Low')
        if str(raw_sev).isdigit():
            val = int(raw_sev)
            if val == 4: severity_str = 'Critical'
            elif val == 3: severity_str = 'High'
            elif val == 2: severity_str = 'Medium'
            else: severity_str = 'Low'
        else:
            severity_str = str(raw_sev).strip().capitalize()
            if severity_str not in ['Critical', 'High', 'Medium', 'Low']:
                severity_str = 'Low'
                
        source_ip = alert_data.get('source_ip', '0.0.0.0')
        destination_ip = alert_data.get('destination_ip', '0.0.0.0')
        
        # Clean timestamps
        timestamp = alert_data.get('timestamp')
        if not timestamp:
            timestamp = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
        elif 'T' in timestamp:
            # truncate microseconds if any to look clean
            timestamp = timestamp.split('.')[0]
            
        # Parse ports
        try:
            source_port = int(alert_data.get('source_port')) if alert_data.get('source_port') is not None else None
        except ValueError:
            source_port = None
            
        try:
            destination_port = int(alert_data.get('destination_port')) if alert_data.get('destination_port') is not None else None
        except ValueError:
            destination_port = None

        # Build descriptions for standard categories if not provided
        description = alert_data.get('description')
        if not description:
            description = f"Network event detected of type {alert_data.get('signature')} via {alert_data.get('protocol')} protocol."

        # Insert Alert record
        new_alert = Alert(
            timestamp=timestamp,
            signature=alert_data.get('signature', 'Unknown Signature'),
            rule_id=alert_data.get('rule_id'),
            severity=severity_str,
            category=alert_data.get('category', 'Other'),
            source_ip=source_ip,
            destination_ip=destination_ip,
            source_port=source_port,
            destination_port=destination_port,
            protocol=alert_data.get('protocol', 'TCP').upper(),
            description=description,
            status='New',
            mode=alert_data.get('mode', 'SIMULATED').upper()
        )
        
        db.session.add(new_alert)
        db.session.commit()
        return new_alert.to_dict()
