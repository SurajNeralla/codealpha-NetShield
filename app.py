import os
import sys
import platform
import threading
import time
import datetime
from flask import Flask, render_template, jsonify, request, send_file, make_response

# Import database and engines
from database.database import db, init_db, SystemSettings, Alert, Rule, Blocklist
from ids.alert_engine import process_incoming_alert
from ids.rule_engine import create_detection_rule, toggle_rule_status, get_filtered_rules
from ids.response_engine import block_source_ip, unblock_source_ip, update_alert_status
from ids.demo_engine import trigger_next_simulated_alert
from ids.suricata_parser import parse_suricata_logs
from reports.report_generator import generate_security_report_data
from reports.pdf_report import generate_pdf_report_stream

app = Flask(__name__)

# Configure SQLAlchemy with SQLite
# Cwd is workspace. Store DB in database/netshield.db.
# Use timeout=30 to avoid SQLite thread-locking issues.
db_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'database')
if not os.path.exists(db_dir):
    os.makedirs(db_dir, exist_ok=True)
db_path = os.path.join(db_dir, 'netshield.db')
app.config['SQLALCHEMY_DATABASE_URI'] = f'sqlite:///{db_path}?timeout=30'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Initialize DB
init_db(app)

# Background Thread Orchestration
monitoring_stop_event = threading.Event()
worker_thread = None

def monitoring_worker(flask_app):
    """
    Background loop that runs continuously.
    Checks monitoring settings and either parses the Suricata log or triggers demo simulation.
    """
    with flask_app.app_context():
        print("NetShield IDS: Background monitoring service started.")
        while not monitoring_stop_event.is_set():
            try:
                # Query database rules/settings
                settings = SystemSettings.query.first()
                if settings and settings.monitoring_enabled:
                    if settings.demo_mode:
                        # Demo Mode: trigger simulated threat event
                        # Generate alert every 4-8 seconds to make the timeline look steady
                        trigger_next_simulated_alert(flask_app)
                        # Sleep 4 seconds + randomized interval to look realistic
                        time.sleep(3 + float(time.time() % 3))
                    else:
                        # Real Mode: read Suricata logs
                        parse_suricata_logs(flask_app, settings.suricata_log_path)
                        time.sleep(2.0)
                else:
                    time.sleep(2.0)
            except Exception as e:
                print(f"Error in background monitoring thread: {e}", file=sys.stderr)
                time.sleep(5.0)

def start_background_monitoring():
    global worker_thread
    if worker_thread is None or not worker_thread.is_alive():
        monitoring_stop_event.clear()
        worker_thread = threading.Thread(target=monitoring_worker, args=(app,), daemon=True)
        worker_thread.start()

# Start background monitoring on boot
start_background_monitoring()


# ==========================================================================
# Page Rendering Routes (HTML Templates)
# ==========================================================================

@app.route('/')
@app.route('/dashboard')
def route_dashboard():
    return render_template('dashboard.html', active_page='dashboard')

@app.route('/alerts')
def route_alerts():
    return render_template('alerts.html', active_page='alerts')

@app.route('/network')
def route_network():
    return render_template('network.html', active_page='network')

@app.route('/rules')
def route_rules():
    return render_template('rules.html', active_page='rules')

@app.route('/blocklist')
def route_blocklist():
    return render_template('blocklist.html', active_page='blocklist')

@app.route('/threat_map')
def route_threat_map():
    return render_template('threat_map.html', active_page='threat_map')

@app.route('/reports')
def route_reports():
    return render_template('reports.html', active_page='reports')

@app.route('/health')
def route_health():
    return render_template('health.html', active_page='health')

@app.route('/documentation')
def route_documentation():
    return render_template('documentation.html', active_page='documentation')

@app.route('/settings')
def route_settings():
    return render_template('settings.html', active_page='settings')


# ==========================================================================
# JSON API Endpoints
# ==========================================================================

@app.route('/api/settings', methods=['GET', 'POST'])
def api_settings():
    if request.method == 'GET':
        settings = SystemSettings.query.first()
        return jsonify(settings.to_dict())
    
    # POST - update settings
    data = request.json or {}
    settings = SystemSettings.query.first()
    if not settings:
        return jsonify({'status': 'error', 'message': 'Settings not initialized'}), 500
        
    path = data.get('suricata_log_path')
    demo = data.get('demo_mode')
    
    if path is not None:
        settings.suricata_log_path = path.strip()
    if demo is not None:
        settings.demo_mode = bool(demo)
        
    db.session.commit()
    return jsonify({'status': 'success', 'settings': settings.to_dict()})

@app.route('/api/monitoring/control', methods=['POST'])
def api_monitoring_control():
    data = request.json or {}
    enable = data.get('enabled')
    demo_mode = data.get('demo_mode')
    
    settings = SystemSettings.query.first()
    if enable is not None:
        settings.monitoring_enabled = bool(enable)
    if demo_mode is not None:
        settings.demo_mode = bool(demo_mode)
        
    db.session.commit()
    
    # Ensure background thread is running
    start_background_monitoring()
    
    return jsonify({'status': 'success', 'settings': settings.to_dict()})

@app.route('/api/demo/trigger', methods=['POST'])
def api_demo_trigger():
    """
    Manually forces generation of a simulated event immediately (useful for demos).
    """
    alert = trigger_next_simulated_alert(app)
    if alert:
        return jsonify({'status': 'success', 'alert': alert})
    return jsonify({'status': 'error', 'message': 'Failed to generate simulated event'}), 500

@app.route('/api/alerts', methods=['GET'])
def api_alerts():
    # Return alerts list, stats counters, and blocklist
    alerts = Alert.query.order_by(Alert.id.desc()).all()
    blocklist = Blocklist.query.all()
    settings = SystemSettings.query.first()
    
    # Compile statistics
    total = len(alerts)
    critical = sum(1 for a in alerts if a.severity == 'Critical')
    high = sum(1 for a in alerts if a.severity == 'High')
    medium = sum(1 for a in alerts if a.severity == 'Medium')
    low = sum(1 for a in alerts if a.severity == 'Low')
    
    stats = {
        'total': total,
        'critical': critical,
        'high': high,
        'medium': medium,
        'low': low,
        'blocked': len(blocklist)
    }
    
    # Check if Suricata log path exists
    suricata_active = False
    if settings and settings.suricata_log_path:
        suricata_active = os.path.exists(settings.suricata_log_path)
        
    return jsonify({
        'alerts': [a.to_dict() for a in alerts],
        'blocklist': [b.to_dict() for b in blocklist],
        'stats': stats,
        'suricata_active': suricata_active
    })

@app.route('/api/alerts/<int:alert_id>', methods=['GET'])
def api_alert_detail(alert_id):
    alert = Alert.query.get(alert_id)
    if alert:
        return jsonify(alert.to_dict())
    return jsonify({'error': 'Alert not found'}), 404

@app.route('/api/alerts/<int:alert_id>/status', methods=['POST'])
def api_update_alert_status(alert_id):
    data = request.json or {}
    new_status = data.get('status')
    try:
        updated = update_alert_status(app, alert_id, new_status)
        if updated:
            return jsonify({'status': 'success', 'alert': updated})
        return jsonify({'status': 'error', 'message': 'Alert not found'}), 404
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 400

@app.route('/api/rules', methods=['GET', 'POST'])
def api_rules():
    if request.method == 'GET':
        rules = Rule.query.order_by(Rule.rule_id.asc()).all()
        return jsonify([r.to_dict() for r in rules])
        
    # POST - create custom rule
    data = request.json or {}
    try:
        new_rule = create_detection_rule(
            app,
            name=data.get('name'),
            category=data.get('category'),
            severity=data.get('severity'),
            protocol=data.get('protocol'),
            condition=data.get('condition')
        )
        return jsonify({'status': 'success', 'rule': new_rule})
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 400

@app.route('/api/rules/<rule_id>/toggle', methods=['POST'])
def api_toggle_rule(rule_id):
    data = request.json or {}
    enabled = data.get('enabled', True)
    updated = toggle_rule_status(app, rule_id, enabled)
    if updated:
        return jsonify({'status': 'success', 'rule': updated})
    return jsonify({'status': 'error', 'message': 'Rule not found'}), 404

@app.route('/api/blocklist', methods=['GET', 'POST'])
def api_blocklist():
    if request.method == 'GET':
        blocks = Blocklist.query.order_by(Blocklist.id.desc()).all()
        return jsonify([b.to_dict() for b in blocks])
        
    # POST - block source IP
    data = request.json or {}
    ip = data.get('ip_address')
    reason = data.get('reason', 'Suspicious activity detected')
    severity = data.get('severity', 'High')
    
    settings = SystemSettings.query.first()
    mode = 'SIMULATED' if (settings and settings.demo_mode) else 'REAL'
    
    blocked = block_source_ip(app, ip, reason, severity, mode)
    if blocked:
        return jsonify({'status': 'success', 'blocked': blocked})
    return jsonify({'status': 'error', 'message': 'IP already blocked or invalid parameters.'}), 400

@app.route('/api/blocklist/remove', methods=['POST'])
def api_blocklist_remove():
    data = request.json or {}
    ip = data.get('ip_address')
    success = unblock_source_ip(app, ip)
    if success:
        return jsonify({'status': 'success'})
    return jsonify({'status': 'error', 'message': 'IP not found in blocklist.'}), 404

@app.route('/api/reports/preview', methods=['GET'])
def api_report_preview():
    try:
        report_data = generate_security_report_data(app)
        return jsonify(report_data)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/reports/export/<format>')
def route_export_report(format):
    try:
        report_data = generate_security_report_data(app)
        
        if format == 'json':
            # Return report as JSON attachment
            response = make_response(jsonify(report_data))
            response.headers["Content-Disposition"] = "attachment; filename=netshield_soc_report.json"
            response.headers["Content-Type"] = "application/json"
            return response
            
        elif format == 'html':
            # Return printable, clean HTML report page
            return render_template('report_print.html', report=report_data)
            
        elif format == 'pdf':
            # Generate reportlab PDF
            pdf_stream = generate_pdf_report_stream(report_data)
            return send_file(
                pdf_stream,
                download_name="netshield_soc_report.pdf",
                as_attachment=True,
                mimetype='application/pdf'
            )
            
        else:
            return "Invalid format selection.", 400
            
    except Exception as e:
        return f"Error exporting report: {e}", 500

@app.route('/api/health')
def api_health_check():
    # diagnostic checks
    settings = SystemSettings.query.first()
    suricata_path = settings.suricata_log_path if settings else ""
    suricata_installed = os.path.exists(suricata_path) if suricata_path else False
    
    total_alerts = Alert.query.count()
    total_rules = Rule.query.count()
    
    health_data = {
        'status': 'healthy',
        'os': f"{platform.system()} {platform.release()} ({platform.machine()})",
        'python_version': sys.version.split(' ')[0],
        'database_path': db_path,
        'suricata_installed': suricata_installed,
        'total_alerts': total_alerts,
        'total_rules': total_rules
    }
    return jsonify(health_data)

# Print report template helper route
@app.route('/reports/print')
def route_print_preview():
    report_data = generate_security_report_data(app)
    return render_template('report_print.html', report=report_data)

if __name__ == '__main__':
    # Start web server
    app.run(debug=True, port=5000)
