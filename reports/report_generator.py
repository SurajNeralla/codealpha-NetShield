import datetime
from sqlalchemy import func
from database.database import db, Alert, Blocklist

def generate_security_report_data(app):
    """
    Queries the database and compiles complete analytical data for the security report.
    Returns a dictionary of reports statistics and recommendations.
    """
    with app.app_context():
        total_alerts = Alert.query.count()
        critical_alerts = Alert.query.filter_by(severity='Critical').count()
        high_alerts = Alert.query.filter_by(severity='High').count()
        medium_alerts = Alert.query.filter_by(severity='Medium').count()
        low_alerts = Alert.query.filter_by(severity='Low').count()
        
        # Top source IPs
        top_ips_query = db.session.query(
            Alert.source_ip, func.count(Alert.id).label('count')
        ).group_by(Alert.source_ip).order_by(func.count(Alert.id).desc()).limit(5).all()
        top_source_ips = [{'ip': ip, 'count': count} for ip, count in top_ips_query]
        
        # Top detected signatures
        top_sigs_query = db.session.query(
            Alert.signature, func.count(Alert.id).label('count'), Alert.severity
        ).group_by(Alert.signature).order_by(func.count(Alert.id).desc()).limit(5).all()
        top_threats = [{'signature': sig, 'count': count, 'severity': sev} for sig, count, sev in top_sigs_query]
        
        # Timeline
        timeline_alerts = Alert.query.order_by(Alert.timestamp.desc()).limit(20).all()
        timeline = []
        for a in timeline_alerts:
            timeline.append({
                'timestamp': a.timestamp,
                'signature': a.signature,
                'severity': a.severity,
                'source_ip': a.source_ip,
                'destination_ip': a.destination_ip,
                'protocol': a.protocol,
                'status': a.status
            })
            
        # Blocked sources count
        blocked_sources = Blocklist.query.count()
        blocked_ips = [b.to_dict() for b in Blocklist.query.order_by(Blocklist.id.desc()).all()]
        
        # Alert status breakdown
        status_new = Alert.query.filter_by(status='New').count()
        status_investigating = Alert.query.filter_by(status='Investigating').count()
        status_resolved = Alert.query.filter_by(status='Resolved').count()
        status_false_positive = Alert.query.filter_by(status='False Positive').count()
        
        # Period
        earliest = Alert.query.order_by(Alert.timestamp.asc()).first()
        latest = Alert.query.order_by(Alert.timestamp.desc()).first()
        
        if earliest and latest:
            monitoring_period = f"{earliest.timestamp} to {latest.timestamp}"
        else:
            monitoring_period = "No monitoring data recorded yet"
            
        # Compile recommendations based on threat categories
        recommendations = []
        threat_categories = [c[0] for c in db.session.query(Alert.category).distinct().all()]
        
        if 'Web Attacks' in threat_categories:
            recommendations.append("Web Server Hardening: Deploy Web Application Firewall (WAF) to filter SQL injection and scanning patterns. Sanitize all backend inputs.")
        if 'Reconnaissance' in threat_categories or 'Network Scanning' in threat_categories:
            recommendations.append("Reconnaissance Mitigation: Implement network rate-limiting. Close unused ports, disable ping responses on external interfaces, and investigate port-scanning host IPs.")
        if 'Authentication Attacks' in threat_categories:
            recommendations.append("Identity & Access: Enforce Multi-Factor Authentication (MFA). Update account lockout policies and configure SSH for key-based authentication only.")
        if 'Malware Indicators' in threat_categories:
            recommendations.append("Endpoint Security: Isolate local hosts communicating with external Command and Control (C2) IPs. Perform host malware scans and update endpoint detection rules.")
        if 'DNS Anomalies' in threat_categories:
            recommendations.append("DNS Security: Restrict outbound DNS queries to authorized local resolvers only. Deploy DNSSEC and enable query logging to detect tunneling.")
            
        # Default safety fallback recommendation
        recommendations.append("Continuous Monitoring: Ensure Suricata logs are monitored daily, blocklist rules are auto-synchronized, and analysts audit active alerts periodically.")
        
        # Summary
        if total_alerts == 0:
            summary = "No security events were recorded during the monitoring window. The network environment remains stable and secure under current baselines."
        elif critical_alerts > 0 or high_alerts > 5:
            summary = "Action Required: The monitoring engine logged critical security events and/or elevated numbers of high-severity alerts. Host isolations and traffic blocks are highly recommended."
        else:
            summary = "Routine Maintenance: Low and medium anomalies detected. Threat indicators are nominal and represent typical background network scanning and policy violations."

        report_data = {
            'title': 'NetShield IDS SOC Security Assessment Report',
            'generated_at': datetime.datetime.now().strftime("%Y-%m-%d %I:%M %p"),
            'monitoring_period': monitoring_period,
            'total_alerts': total_alerts,
            'critical_alerts': critical_alerts,
            'high_alerts': high_alerts,
            'medium_alerts': medium_alerts,
            'low_alerts': low_alerts,
            'top_source_ips': top_source_ips,
            'top_threats': top_threats,
            'timeline': timeline,
            'blocked_sources': blocked_sources,
            'blocked_ips': blocked_ips,
            'status_breakdown': {
                'New': status_new,
                'Investigating': status_investigating,
                'Resolved': status_resolved,
                'False Positive': status_false_positive
            },
            'recommendations': recommendations,
            'summary': summary
        }
        
        return report_data
