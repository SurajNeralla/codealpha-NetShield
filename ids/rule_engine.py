import re
from database.database import db, Rule

def create_detection_rule(app, name, category, severity, protocol, condition, action='Alert'):
    """
    Validates and stores a new user-configured custom detection rule in the database.
    Running under Flask app context is required.
    """
    if not name or not category or not severity or not protocol or not condition:
        raise ValueError("All fields (Name, Category, Severity, Protocol, Condition) are required.")
    
    severity = severity.strip().capitalize()
    if severity not in ['Critical', 'High', 'Medium', 'Low']:
        raise ValueError("Invalid severity value. Must be Critical, High, Medium, or Low.")
        
    protocol = protocol.strip().upper()
    if protocol not in ['TCP', 'UDP', 'ICMP', 'HTTP', 'DNS']:
        raise ValueError("Invalid protocol. Must be TCP, UDP, ICMP, HTTP, or DNS.")
        
    with app.app_context():
        # Generate custom rule ID
        last_rule = Rule.query.filter(Rule.rule_id.like('SID-%')).order_by(Rule.id.desc()).first()
        if last_rule:
            try:
                last_num = int(last_rule.rule_id.split('-')[1])
                next_id = f"SID-{last_num + 1}"
            except (IndexError, ValueError):
                next_id = f"SID-2001"
        else:
            next_id = "SID-2001"
            
        new_rule = Rule(
            rule_id=next_id,
            name=name,
            category=category,
            severity=severity,
            protocol=protocol,
            condition=condition,
            enabled=True,
            action=action
        )
        
        db.session.add(new_rule)
        db.session.commit()
        return new_rule.to_dict()

def toggle_rule_status(app, rule_id, enabled):
    """
    Enables or disables a specific detection rule.
    """
    with app.app_context():
        rule = Rule.query.filter_by(rule_id=rule_id).first()
        if not rule:
            return None
        rule.enabled = bool(enabled)
        db.session.commit()
        return rule.to_dict()

def get_filtered_rules(app, search_query=None, severity=None, category=None):
    """
    Retrieves rules based on search queries, severity rating, and category.
    """
    with app.app_context():
        query = Rule.query
        if search_query:
            query = query.filter(
                (Rule.name.like(f"%{search_query}%")) | 
                (Rule.rule_id.like(f"%{search_query}%")) | 
                (Rule.condition.like(f"%{search_query}%"))
            )
        if severity:
            query = query.filter_by(severity=severity)
        if category:
            query = query.filter_by(category=category)
            
        return [rule.to_dict() for rule in query.order_by(Rule.rule_id.asc()).all()]
