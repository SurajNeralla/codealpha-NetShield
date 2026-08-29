import io
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, HRFlowable
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch

def generate_pdf_report_stream(report_data):
    """
    Generates a beautifully styled, professional PDF report using reportlab flowables.
    Returns an io.BytesIO stream containing the PDF document.
    """
    buffer = io.BytesIO()
    
    # Page setup - 0.5 inch margins (36 points) for maximum grid availability
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=36,
        leftMargin=36,
        topMargin=36,
        bottomMargin=36
    )
    
    styles = getSampleStyleSheet()
    
    # Custom styles with explicit leading to prevent overlap issues
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=22,
        leading=26,
        textColor=colors.HexColor('#0f172a'), # Dark Navy
        alignment=0,
        spaceAfter=4
    )
    
    subtitle_style = ParagraphStyle(
        'DocSubTitle',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=10,
        leading=14,
        textColor=colors.HexColor('#64748b'), # Slate gray
        spaceAfter=12
    )
    
    h1_style = ParagraphStyle(
        'SectionHeader',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=14,
        leading=18,
        textColor=colors.HexColor('#1e3a8a'), # Deep blue
        spaceBefore=10,
        spaceAfter=6,
        keepWithNext=True
    )
    
    body_style = ParagraphStyle(
        'Body',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9.5,
        leading=13.5,
        textColor=colors.HexColor('#334155'),
        spaceAfter=6
    )
    
    bullet_style = ParagraphStyle(
        'Bullet',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9,
        leading=13,
        textColor=colors.HexColor('#334155'),
        leftIndent=15,
        firstLineIndent=-10,
        spaceAfter=5
    )

    cell_style = ParagraphStyle(
        'Cell',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=8.5,
        leading=11.5,
        textColor=colors.HexColor('#334155')
    )
    
    cell_header_style = ParagraphStyle(
        'CellHeader',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=8.5,
        leading=11.5,
        textColor=colors.HexColor('#ffffff')
    )

    severity_critical = ParagraphStyle('CriticalSev', parent=cell_style, fontName='Helvetica-Bold', textColor=colors.HexColor('#ef4444'))
    severity_high = ParagraphStyle('HighSev', parent=cell_style, fontName='Helvetica-Bold', textColor=colors.HexColor('#f97316'))
    severity_medium = ParagraphStyle('MediumSev', parent=cell_style, fontName='Helvetica-Bold', textColor=colors.HexColor('#eab308'))
    severity_low = ParagraphStyle('LowSev', parent=cell_style, fontName='Helvetica-Bold', textColor=colors.HexColor('#10b981'))

    story = []
    
    # 1. Header Band
    story.append(Paragraph("NETSHIELD IDS", ParagraphStyle('TopHeader', parent=styles['Normal'], fontName='Helvetica-Bold', fontSize=10, leading=12, textColor=colors.HexColor('#2563eb'))))
    story.append(Paragraph("Network Intrusion Detection & Monitoring System", ParagraphStyle('TopSubHeader', parent=styles['Normal'], fontName='Helvetica-Bold', fontSize=8, leading=10, textColor=colors.HexColor('#64748b'))))
    story.append(Spacer(1, 5))
    story.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor('#cbd5e1'), spaceAfter=10))
    
    # 2. Document Title
    story.append(Paragraph(report_data['title'], title_style))
    story.append(Paragraph(f"<b>Monitoring Period:</b> {report_data['monitoring_period']} &nbsp;&nbsp;|&nbsp;&nbsp; <b>Report Generated:</b> {report_data['generated_at']}", subtitle_style))
    
    # 3. Executive Summary
    story.append(Paragraph("Executive Summary", h1_style))
    story.append(Paragraph(report_data['summary'], body_style))
    story.append(Spacer(1, 5))
    
    # 4. Security Statistics Table
    story.append(Paragraph("IDS Threat Alert Statistics", h1_style))
    
    stats_data = [
        [Paragraph("Severity Level", cell_header_style), Paragraph("Alert Count", cell_header_style), Paragraph("Classification & Threat Description", cell_header_style)],
        [Paragraph("CRITICAL", severity_critical), Paragraph(str(report_data['critical_alerts']), cell_style), Paragraph("Immediate attention required. Inbound application exploitation attempts, malware callbacks, or active threats.", cell_style)],
        [Paragraph("HIGH", severity_high), Paragraph(str(report_data['high_alerts']), cell_style), Paragraph("Elevated threat activity. Rapid scans, SSH credential attacks, or host enumeration.", cell_style)],
        [Paragraph("MEDIUM", severity_medium), Paragraph(str(report_data['medium_alerts']), cell_style), Paragraph("Suspicious behavior. Custom HTTP scanning agent headers or unusual DNS patterns.", cell_style)],
        [Paragraph("LOW", severity_low), Paragraph(str(report_data['low_alerts']), cell_style), Paragraph("Low-risk network anomaly, baseline policy violations, or informational indicators.", cell_style)],
        [Paragraph("TOTAL ALERTS", ParagraphStyle('TotalTxt', parent=cell_style, fontName='Helvetica-Bold')), Paragraph(str(report_data['total_alerts']), ParagraphStyle('TotalVal', parent=cell_style, fontName='Helvetica-Bold')), Paragraph("Cumulative intrusion events parsed from active monitoring sensor log records.", cell_style)]
    ]
    
    stats_table = Table(stats_data, colWidths=[1.3*inch, 1.0*inch, 5.2*inch])
    stats_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#1e293b')),
        ('ALIGN', (0,0), (-1,-1), 'LEFT'),
        ('VALIGN', (0,0), (-1,-1), 'TOP'),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e2e8f0')),
        ('BACKGROUND', (0,1), (-1,1), colors.HexColor('#fef2f2')),  # Light Red background for Critical
        ('BACKGROUND', (0,-1), (-1,-1), colors.HexColor('#f8fafc')), # Light Gray background for Total
        ('BOTTOMPADDING', (0,0), (-1,-1), 5),
        ('TOPPADDING', (0,0), (-1,-1), 5),
    ]))
    story.append(stats_table)
    story.append(Spacer(1, 10))
    
    # 5. Threats and Attackers Analysis
    story.append(Paragraph("Threat Vector & Attribution Analysis", h1_style))
    
    # Top IPs Table
    ip_table_content = [[Paragraph("Top Source Host IPs", cell_header_style), Paragraph("Alert Count", cell_header_style)]]
    if report_data['top_source_ips']:
        for item in report_data['top_source_ips']:
            ip_table_content.append([Paragraph(item['ip'], cell_style), Paragraph(str(item['count']), cell_style)])
    else:
        ip_table_content.append([Paragraph("No source IPs logged", cell_style), Paragraph("0", cell_style)])
        
    ip_table = Table(ip_table_content, colWidths=[2.2*inch, 1.2*inch])
    ip_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#334155')),
        ('ALIGN', (0,0), (-1,-1), 'LEFT'),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e2e8f0')),
        ('BOTTOMPADDING', (0,0), (-1,-1), 4),
        ('TOPPADDING', (0,0), (-1,-1), 4),
    ]))
    
    # Top Threats Table
    threat_table_content = [[Paragraph("Identified Threat Signature", cell_header_style), Paragraph("Severity", cell_header_style), Paragraph("Count", cell_header_style)]]
    if report_data['top_threats']:
        for item in report_data['top_threats']:
            sev_p = severity_low
            if item['severity'] == 'Critical': sev_p = severity_critical
            elif item['severity'] == 'High': sev_p = severity_high
            elif item['severity'] == 'Medium': sev_p = severity_medium
            threat_table_content.append([
                Paragraph(item['signature'], cell_style),
                Paragraph(item['severity'], sev_p),
                Paragraph(str(item['count']), cell_style)
            ])
    else:
        threat_table_content.append([Paragraph("No threats identified", cell_style), Paragraph("-", cell_style), Paragraph("0", cell_style)])
        
    threat_table = Table(threat_table_content, colWidths=[2.2*inch, 1.0*inch, 0.7*inch])
    threat_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#334155')),
        ('ALIGN', (0,0), (-1,-1), 'LEFT'),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e2e8f0')),
        ('BOTTOMPADDING', (0,0), (-1,-1), 4),
        ('TOPPADDING', (0,0), (-1,-1), 4),
    ]))
    
    # Combined side-by-side Table (Fits 7.5 inches width)
    side_by_side = Table([[ip_table, '', threat_table]], colWidths=[3.4*inch, 0.2*inch, 3.9*inch])
    side_by_side.setStyle(TableStyle([
        ('VALIGN', (0,0), (-1,-1), 'TOP'),
        ('LEFTPADDING', (0,0), (-1,-1), 0),
        ('RIGHTPADDING', (0,0), (-1,-1), 0),
        ('BOTTOMPADDING', (0,0), (-1,-1), 0),
        ('TOPPADDING', (0,0), (-1,-1), 0),
    ]))
    story.append(side_by_side)
    story.append(Spacer(1, 10))
    
    # Force pagebreak for clean reading
    story.append(PageBreak())
    
    # 6. Incident Timeline
    story.append(Paragraph("Security Events Chronicle (Timeline)", h1_style))
    story.append(Paragraph("The log below lists recent network security events processed sequentially by the detection parser:", body_style))
    story.append(Spacer(1, 4))
    
    timeline_data = [
        [
            Paragraph("Timestamp", cell_header_style),
            Paragraph("Intrusion Signature", cell_header_style),
            Paragraph("Severity", cell_header_style),
            Paragraph("Source IP", cell_header_style),
            Paragraph("Proto", cell_header_style),
            Paragraph("State", cell_header_style)
        ]
    ]
    
    if report_data['timeline']:
        for alert in report_data['timeline']:
            sev_p = severity_low
            if alert['severity'] == 'Critical': sev_p = severity_critical
            elif alert['severity'] == 'High': sev_p = severity_high
            elif alert['severity'] == 'Medium': sev_p = severity_medium
            
            # Format time representation
            raw_time = alert['timestamp']
            if 'T' in raw_time:
                date_part, time_part = raw_time.split('T')
                time_str = f"{date_part} {time_part[:8]}"
            else:
                time_str = raw_time
                
            timeline_data.append([
                Paragraph(time_str, cell_style),
                Paragraph(alert['signature'], cell_style),
                Paragraph(alert['severity'], sev_p),
                Paragraph(alert['source_ip'], cell_style),
                Paragraph(alert['protocol'], cell_style),
                Paragraph(alert['status'], cell_style)
            ])
    else:
        timeline_data.append([Paragraph("No network intrusion events currently logged in the threat history database.", cell_style), '', '', '', '', ''])
        
    timeline_table = Table(timeline_data, colWidths=[1.3*inch, 2.4*inch, 0.9*inch, 1.1*inch, 0.8*inch, 1.0*inch])
    t_style = [
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#1e293b')),
        ('ALIGN', (0,0), (-1,-1), 'LEFT'),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#cbd5e1')),
        ('BOTTOMPADDING', (0,0), (-1,-1), 4),
        ('TOPPADDING', (0,0), (-1,-1), 4),
    ]
    if not report_data['timeline']:
        t_style.append(('SPAN', (0,1), (-1,1)))
        
    timeline_table.setStyle(TableStyle(t_style))
    story.append(timeline_table)
    story.append(Spacer(1, 10))
    
    # 7. Response Actions Log
    story.append(Paragraph("Incident Response Operations & Actions", h1_style))
    story.append(Paragraph(f"NetShield analyst responses triggered administrative blocks on active source hosts. Total blocked sources in blocklist: <b>{report_data['blocked_sources']}</b>.", body_style))
    story.append(Spacer(1, 3))
    
    block_data = [
        [
            Paragraph("Blocked IP Host", cell_header_style),
            Paragraph("Reason / Incident Trigger", cell_header_style),
            Paragraph("Severity", cell_header_style),
            Paragraph("Action Time", cell_header_style),
            Paragraph("Block Status", cell_header_style)
        ]
    ]
    
    if report_data['blocked_ips']:
        for b in report_data['blocked_ips']:
            block_data.append([
                Paragraph(b['ip_address'], cell_style),
                Paragraph(b['reason'], cell_style),
                Paragraph(b['severity'], cell_style),
                Paragraph(b['created_at'], cell_style),
                Paragraph(b['status'], cell_style)
            ])
    else:
        block_data.append([Paragraph("No source hosts are currently restricted in the application blocklist.", cell_style), '', '', '', ''])
        
    block_table = Table(block_data, colWidths=[1.4*inch, 2.9*inch, 0.9*inch, 1.2*inch, 1.1*inch])
    b_style = [
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#475569')),
        ('ALIGN', (0,0), (-1,-1), 'LEFT'),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e2e8f0')),
        ('BOTTOMPADDING', (0,0), (-1,-1), 4),
        ('TOPPADDING', (0,0), (-1,-1), 4),
    ]
    if not report_data['blocked_ips']:
        b_style.append(('SPAN', (0,1), (-1,1)))
    block_table.setStyle(TableStyle(b_style))
    story.append(block_table)
    story.append(Spacer(1, 10))
    
    # 8. Security Recommendations
    story.append(Paragraph("Security Mitigation & Action Plan", h1_style))
    for idx, rec in enumerate(report_data['recommendations']):
        story.append(Paragraph(f"<b>{idx+1}.</b> {rec}", bullet_style))
        
    story.append(Spacer(1, 15))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#cbd5e1'), spaceAfter=8))
    story.append(Paragraph("NetShield Security Operations Center (SOC) Automated Assessment report. Generated for evaluation and defense validation purposes.", ParagraphStyle('FooterText', parent=styles['Normal'], fontName='Helvetica', fontSize=7.5, leading=10, textColor=colors.HexColor('#94a3b8'), alignment=1)))
    
    # Build document
    doc.build(story)
    
    buffer.seek(0)
    return buffer
