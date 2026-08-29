import os
import json
import traceback
from ids.alert_engine import process_incoming_alert

# In-memory dictionary tracking current file offsets for parsed logs.
# Key: file_path, Value: byte offset
_file_offsets = {}

def parse_suricata_logs(app, log_path):
    """
    Parses any newly appended lines in the Suricata eve.json log file.
    Updates the file pointer/offset to ensure we do not parse duplicate alerts.
    """
    if not log_path or not os.path.exists(log_path):
        return []

    parsed_alerts = []
    
    try:
        # Get current file size
        file_size = os.path.getsize(log_path)
        
        # Determine starting offset
        offset = _file_offsets.get(log_path, 0)
        
        # If offset is 0 and file is large, start from the end to avoid processing old historical logs
        if offset == 0:
            if file_size > 1024 * 102: # If file > 100KB, seek to end
                offset = file_size
                _file_offsets[log_path] = offset
                return []
                
        # If file was truncated/rotated, reset offset
        if file_size < offset:
            offset = 0
            
        if file_size == offset:
            return [] # No new data
            
        with open(log_path, 'r', encoding='utf-8', errors='ignore') as f:
            f.seek(offset)
            lines = f.readlines()
            # Update the stored offset
            _file_offsets[log_path] = f.tell()
            
        for line in lines:
            line = line.strip()
            if not line:
                continue
                
            try:
                event = json.loads(line)
                # We only process 'alert' events
                if event.get('event_type') == 'alert':
                    alert_info = event.get('alert', {})
                    
                    # Map Suricata severity (1 = high/critical, 2 = medium, 3 = low usually)
                    suricata_severity = alert_info.get('severity', 3)
                    if suricata_severity == 1:
                        severity_str = 'Critical'
                    elif suricata_severity == 2:
                        severity_str = 'High'
                    elif suricata_severity == 3:
                        severity_str = 'Medium'
                    else:
                        severity_str = 'Low'
                        
                    # Build alert data package
                    alert_payload = {
                        "timestamp": event.get('timestamp'),
                        "signature": alert_info.get('signature', 'Suricata Alert'),
                        "rule_id": f"SID-{alert_info.get('signature_id', '0000')}",
                        "severity": severity_str,
                        "category": alert_info.get('category', 'Network Event'),
                        "source_ip": event.get('src_ip', '0.0.0.0'),
                        "destination_ip": event.get('dest_ip', '0.0.0.0'),
                        "source_port": event.get('src_port'),
                        "destination_port": event.get('dest_port'),
                        "protocol": event.get('proto', 'TCP'),
                        "description": f"Suricata rule SID-{alert_info.get('signature_id')} matched packet content. Category: {alert_info.get('category')}. Action: {alert_info.get('action')}",
                        "mode": "REAL"
                    }
                    
                    # Save via alert engine
                    saved_alert = process_incoming_alert(app, alert_payload)
                    parsed_alerts.append(saved_alert)
            except json.JSONDecodeError:
                # Skip invalid json lines
                continue
            except Exception as e:
                print(f"Error parsing Suricata line: {e}")
                continue
                
    except Exception as e:
        print(f"Error reading Suricata log file {log_path}: {e}")
        traceback.print_exc()
        
    return parsed_alerts
