import os
import csv
import io
import json
from datetime import datetime, timezone
from sqlalchemy import func
from fpdf import FPDF
from src.models import PacketRecord, ThreatAlert, NetworkFlow, GeoIPCache
from src.database import db_session

class PacketForgePDF(FPDF):
    """Custom FPDF builder for PacketForge reports with cybersecurity aesthetics"""
    
    def header(self):
        # Draw header banner
        self.set_fill_color(12, 12, 12) # Dark primary
        self.rect(0, 0, 210, 35, 'F')
        
        self.set_text_color(0, 210, 255) # Cyber Cyan
        self.set_font('Helvetica', 'B', 18)
        self.cell(0, 5, 'PACKETFORGE TRAFFIC ANALYSIS REPORT', ln=True, align='L')
        
        self.set_text_color(180, 180, 180)
        self.set_font('Helvetica', 'I', 9)
        self.cell(0, 10, f'Generated on: {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")} | Classification: RESTRICTED', ln=True, align='L')
        self.ln(5)
        
    def footer(self):
        self.set_y(-15)
        self.set_text_color(120, 120, 120)
        self.set_font('Helvetica', 'I', 8)
        self.cell(0, 10, f'PacketForge SOC Platform | Page {self.page_no()}', align='C')

    def chapter_title(self, label):
        self.set_fill_color(30, 30, 40)
        self.set_text_color(255, 255, 255)
        self.set_font('Helvetica', 'B', 12)
        self.cell(0, 8, f"  {label}", fill=True, ln=True, align='L')
        self.ln(3)

def get_report_data(db, start_time: datetime, end_time: datetime) -> dict:
    """Query and aggregate report statistics from DB"""
    # 1. Traffic Summary
    total_packets = db.query(PacketRecord).filter(PacketRecord.timestamp.between(start_time, end_time)).count()
    total_bytes = db.query(func.sum(PacketRecord.length)).filter(PacketRecord.timestamp.between(start_time, end_time)).scalar() or 0
    
    duration = (end_time - start_time).total_seconds()
    packets_per_sec = round(total_packets / duration, 2) if duration > 0 else 0
    avg_size = round(total_bytes / total_packets, 2) if total_packets > 0 else 0
    
    # 2. Protocol distribution
    protocols = db.query(PacketRecord.protocol, func.count(PacketRecord.id))\
                  .filter(PacketRecord.timestamp.between(start_time, end_time))\
                  .group_by(PacketRecord.protocol).all()
    protocols_summary = [{"protocol": p[0], "count": p[1], "percentage": round((p[1]/total_packets)*100, 2)} for p in protocols] if total_packets > 0 else []
    
    # 3. Top Talkers
    top_sources = db.query(PacketRecord.source_ip, func.count(PacketRecord.id), func.sum(PacketRecord.length))\
                    .filter(PacketRecord.timestamp.between(start_time, end_time))\
                    .group_by(PacketRecord.source_ip)\
                    .order_by(func.count(PacketRecord.id).desc()).limit(5).all()
                    
    top_dests = db.query(PacketRecord.dest_ip, func.count(PacketRecord.id), func.sum(PacketRecord.length))\
                  .filter(PacketRecord.timestamp.between(start_time, end_time))\
                  .group_by(PacketRecord.dest_ip)\
                  .order_by(func.count(PacketRecord.id).desc()).limit(5).all()
                  
    # 4. Threats Summary
    total_alerts = db.query(ThreatAlert).filter(ThreatAlert.timestamp.between(start_time, end_time)).count()
    alerts_by_rule = db.query(ThreatAlert.rule_name, func.count(ThreatAlert.id))\
                       .filter(ThreatAlert.timestamp.between(start_time, end_time))\
                       .group_by(ThreatAlert.rule_name).all()
                       
    alerts_by_severity = db.query(ThreatAlert.severity, func.count(ThreatAlert.id))\
                           .filter(ThreatAlert.timestamp.between(start_time, end_time))\
                           .group_by(ThreatAlert.severity).all()
                           
    recent_threat_alerts = db.query(ThreatAlert).filter(ThreatAlert.timestamp.between(start_time, end_time))\
                             .order_by(ThreatAlert.timestamp.desc()).limit(10).all()
                             
    # 5. GeoIP Countries
    geo_counts = db.query(PacketRecord.country, func.count(PacketRecord.id))\
                   .filter(PacketRecord.timestamp.between(start_time, end_time))\
                   .group_by(PacketRecord.country)\
                   .order_by(func.count(PacketRecord.id).desc()).limit(5).all()

    return {
        "time_range": {
            "start": start_time.isoformat(),
            "end": end_time.isoformat(),
            "duration_seconds": round(duration, 2)
        },
        "traffic_summary": {
            "total_packets": total_packets,
            "total_bytes": total_bytes,
            "packets_per_second": packets_per_sec,
            "average_packet_size": avg_size
        },
        "protocols": protocols_summary,
        "top_sources": [{"ip": s[0], "packets": s[1], "bytes": s[2]} for s in top_sources],
        "top_destinations": [{"ip": d[0], "packets": d[1], "bytes": d[2]} for d in top_dests],
        "threats": {
            "total_alerts": total_alerts,
            "by_rule": [{"rule": r[0], "count": r[1]} for r in alerts_by_rule],
            "by_severity": [{"severity": s[0], "count": s[1]} for s in alerts_by_severity],
            "recent": [a.to_dict() for a in recent_threat_alerts]
        },
        "geo_summary": [{"country": g[0] or "Unknown", "packets": g[1]} for g in geo_counts]
    }

def generate_json_report(db, start_time: datetime, end_time: datetime) -> str:
    """Generate structured JSON report"""
    data = get_report_data(db, start_time, end_time)
    return json.dumps(data, indent=2)

def generate_csv_report(db, start_time: datetime, end_time: datetime) -> str:
    """Generate comprehensive CSV report of packet flows"""
    packets = db.query(PacketRecord).filter(PacketRecord.timestamp.between(start_time, end_time))\
                .order_by(PacketRecord.timestamp.asc()).all()
                
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Timestamp", "Source IP", "Destination IP", "Source Port", "Destination Port", "Protocol", "Length", "Info", "Country", "ASN"])
    
    for p in packets:
        writer.writerow([
            p.timestamp.isoformat(), p.source_ip, p.dest_ip,
            p.source_port or "", p.dest_port or "",
            p.protocol, p.length, p.info or "", p.country or "", p.asn or ""
        ])
    return output.getvalue()

def generate_pdf_report(db, start_time: datetime, end_time: datetime, output_dir: str) -> str:
    """Generate professional styled PDF report"""
    data = get_report_data(db, start_time, end_time)
    
    if not os.path.exists(output_dir):
        os.makedirs(output_dir)
        
    filename = f"packetforge_report_{int(datetime.now(timezone.utc).timestamp())}.pdf"
    file_path = os.path.join(output_dir, filename)
    
    pdf = PacketForgePDF()
    pdf.add_page()
    pdf.set_font("Helvetica", size=10)
    pdf.ln(25) # Margin from custom header
    
    # Section 1: Executive Summary
    pdf.chapter_title("1. EXECUTIVE SUMMARY")
    pdf.set_font("Helvetica", 'B', 10)
    pdf.cell(50, 6, "Metric", border=1)
    pdf.cell(50, 6, "Value", border=1, ln=True)
    
    pdf.set_font("Helvetica", size=10)
    summary_metrics = [
        ("Time Window Start", data["time_range"]["start"]),
        ("Time Window End", data["time_range"]["end"]),
        ("Total Packets Captured", f"{data['traffic_summary']['total_packets']:,}"),
        ("Total Volume (Bytes)", f"{data['traffic_summary']['total_bytes']:,} Bytes"),
        ("Avg Packet Rate", f"{data['traffic_summary']['packets_per_second']}/s"),
        ("Average Packet Size", f"{data['traffic_summary']['average_packet_size']} Bytes"),
        ("Threat Alerts Triggered", str(data["threats"]["total_alerts"]))
    ]
    
    for metric, val in summary_metrics:
        pdf.cell(50, 6, metric, border=1)
        pdf.cell(50, 6, val, border=1, ln=True)
    pdf.ln(10)
    
    # Section 2: Threat Analysis Summary
    pdf.chapter_title("2. THREAT ALERTS & ATTACKS")
    if data["threats"]["total_alerts"] == 0:
        pdf.set_text_color(0, 150, 0)
        pdf.cell(0, 6, "No high-risk network intrusions or anomalies were detected during the analysis timeframe.", ln=True)
        pdf.set_text_color(0, 0, 0)
    else:
        pdf.cell(0, 6, f"Total Detections: {data['threats']['total_alerts']} alerts.", ln=True)
        pdf.ln(2)
        
        # Severity breakdown table
        pdf.set_font("Helvetica", 'B', 10)
        pdf.cell(40, 6, "Severity Level", border=1)
        pdf.cell(40, 6, "Incident Count", border=1, ln=True)
        pdf.set_font("Helvetica", size=10)
        
        for sev in data["threats"]["by_severity"]:
            pdf.cell(40, 6, sev["severity"], border=1)
            pdf.cell(40, 6, str(sev["count"]), border=1, ln=True)
        pdf.ln(5)
        
        # Triggered rules table
        pdf.set_font("Helvetica", 'B', 10)
        pdf.cell(80, 6, "Detection Rule / Signature", border=1)
        pdf.cell(40, 6, "Trigger Count", border=1, ln=True)
        pdf.set_font("Helvetica", size=10)
        
        for rule in data["threats"]["by_rule"]:
            pdf.cell(80, 6, rule["rule"], border=1)
            pdf.cell(40, 6, str(rule["count"]), border=1, ln=True)
            
    pdf.ln(10)
    
    # Section 3: Protocols Distribution
    pdf.chapter_title("3. NETWORK PROTOCOLS ANALYSIS")
    pdf.set_font("Helvetica", 'B', 10)
    pdf.cell(40, 6, "Protocol Name", border=1)
    pdf.cell(40, 6, "Packet Count", border=1)
    pdf.cell(40, 6, "Volume Percentage", border=1, ln=True)
    pdf.set_font("Helvetica", size=10)
    
    for p in data["protocols"]:
        pdf.cell(40, 6, p["protocol"], border=1)
        pdf.cell(40, 6, f"{p['count']:,}", border=1)
        pdf.cell(40, 6, f"{p['percentage']}%", border=1, ln=True)
    pdf.ln(10)
    
    # Section 4: Top Talkers (Sources)
    pdf.chapter_title("4. TOP TRAFFIC TALKERS (SOURCE IPS)")
    pdf.set_font("Helvetica", 'B', 10)
    pdf.cell(60, 6, "Source IP Address", border=1)
    pdf.cell(40, 6, "Packets Transmitted", border=1)
    pdf.cell(50, 6, "Total Bytes", border=1, ln=True)
    pdf.set_font("Helvetica", size=10)
    
    for s in data["top_sources"]:
        pdf.cell(60, 6, s["ip"], border=1)
        pdf.cell(40, 6, f"{s['packets']:,}", border=1)
        pdf.cell(50, 6, f"{s['bytes']:,} B", border=1, ln=True)
    pdf.ln(10)
    
    # Section 5: Geographical Distribution
    pdf.chapter_title("5. ATTACK ORIGINS (GEO-IP)")
    pdf.set_font("Helvetica", 'B', 10)
    pdf.cell(60, 6, "Source Country", border=1)
    pdf.cell(40, 6, "Packet Traffic Count", border=1, ln=True)
    pdf.set_font("Helvetica", size=10)
    
    for g in data["geo_summary"]:
        pdf.cell(60, 6, g["country"], border=1)
        pdf.cell(40, 6, f"{g['packets']:,}", border=1, ln=True)
        
    pdf.output(file_path)
    return file_path
