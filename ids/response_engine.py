import datetime
from database.database import db, Alert, Blocklist

def block_source_ip(app, ip_address, reason, severity, mode='SIMULATED'):
    """
    Simulates blocking a source IP address by logging it to the blocklist database.
    This creates an application-level block without affecting the actual OS firewall.
    """
    if not ip_address:
        return None
        
    with app.app_context():
        # Check if already blocked
        existing = Blocklist.query.filter_by(ip_address=ip_address).first()
        if existing:
            existing.status = 'Blocked'
            existing.reason = reason
            existing.severity = severity
            existing.created_at = datetime.datetime.now().strftime("%I:%M %p")
            db.session.commit()
            return existing.to_dict()
            
        new_block = Blocklist(
            ip_address=ip_address,
            reason=reason,
            severity=severity,
            created_at=datetime.datetime.now().strftime("%I:%M %p"),
            status='Blocked',
            mode=mode.upper()
        )
        
        db.session.add(new_block)
        
        # Also mark all current alerts from this source IP as Investigating / Resolved if needed,
        # or we can leave them for manual review. Let's just update the status of the trigger alert to Investigating.
        
        db.session.commit()
        return new_block.to_dict()

def unblock_source_ip(app, ip_address):
    """
    Removes a source IP address from the simulated blocklist.
    """
    with app.app_context():
        blocked = Blocklist.query.filter_by(ip_address=ip_address).first()
        if not blocked:
            return False
            
        db.session.delete(blocked)
        db.session.commit()
        return True

def update_alert_status(app, alert_id, new_status):
    """
    Updates the analyst review status of a specific alert.
    Allowed states: New, Investigating, Resolved, False Positive.
    """
    valid_statuses = ['New', 'Investigating', 'Resolved', 'False Positive']
    if new_status not in valid_statuses:
        raise ValueError(f"Invalid alert status. Must be one of {valid_statuses}")
        
    with app.app_context():
        alert = Alert.query.get(alert_id)
        if not alert:
            return None
            
        alert.status = new_status
        db.session.commit()
        return alert.to_dict()
