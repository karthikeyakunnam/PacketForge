import os
from datetime import datetime, timezone
from collections import Counter
from scapy.all import PcapReader
from src.packet_sniffer import PacketSniffer
from src.database import db_session
from src.models import ReportMeta

def analyze_pcap_file(file_path: str) -> dict:
    """Analyze PCAP/PCAPNG file, populate database, and generate statistics summary"""
    if not os.path.exists(file_path):
        return {"error": "PCAP file not found"}
        
    start_time = datetime.now(timezone.utc)
    
    # Instantiate sniffer with silent mode (real_time=False) to reuse parser
    sniffer = PacketSniffer(real_time=False)
    
    total_packets = 0
    malicious_ips_spotted = set()
    protocol_counts = Counter()
    ip_sources = Counter()
    ip_destinations = Counter()
    length_sum = 0
    
    try:
        # Read PCAP iteratively to avoid loading large files fully into memory
        with PcapReader(file_path) as reader:
            for packet in reader:
                # Reuse packet sniffer parsing and database pipeline
                # This will run GeoIP, threat checks, NetFlow, Asset discovery, and save packet to DB!
                sniffer.packet_handler(packet)
                total_packets += 1
                
                # Extract some stats for report generation
                p_info = sniffer.captured_packets[-1] if sniffer.captured_packets else None
                if p_info:
                    protocol_counts[p_info.protocol] += 1
                    ip_sources[p_info.source_ip] += 1
                    ip_destinations[p_info.dest_ip] += 1
                    length_sum += p_info.length
                    
    except Exception as e:
        print(f"Error parsing PCAP file {file_path}: {e}")
        return {"error": f"Failed to parse PCAP file: {str(e)}"}
        
    end_time = datetime.now(timezone.utc)
    duration_sec = (end_time - start_time).total_seconds()
    
    # Calculate percentages
    protocols_summary = {}
    for proto, count in protocol_counts.items():
        protocols_summary[proto] = {
            "count": count,
            "percentage": round((count / total_packets) * 100, 2) if total_packets > 0 else 0
        }
        
    summary = {
        "filename": os.path.basename(file_path),
        "file_size_bytes": os.path.getsize(file_path),
        "total_packets": total_packets,
        "duration_seconds": round(duration_sec, 2),
        "average_packet_size": round(length_sum / total_packets, 2) if total_packets > 0 else 0,
        "total_bytes": length_sum,
        "protocols": protocols_summary,
        "top_sources": dict(ip_sources.most_common(5)),
        "top_destinations": dict(ip_destinations.most_common(5)),
        "threat_count": len(sniffer.detector.last_alert_time) # Count distinct alert types triggered
    }
    
    # Save Report record in Database
    db = db_session()
    try:
        report_meta = ReportMeta(
            timestamp=datetime.now(timezone.utc),
            report_name=f"PCAP Analysis: {os.path.basename(file_path)}",
            report_type="JSON",
            file_path=file_path,
            summary_data=summary
        )
        db.add(report_meta)
        db.commit()
        summary["report_id"] = report_meta.id
    except Exception as e:
        db.rollback()
        print(f"Error saving PCAP report metadata: {e}")
    finally:
        db.close()
        
    return summary
