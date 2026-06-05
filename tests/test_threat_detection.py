import sys
import os
from datetime import datetime, timezone, timedelta
from unittest.mock import patch, MagicMock

# Adjust path dynamically
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.database import db_session
from src.services.detector import ThreatDetector
from src.models import ThreatAlert

def main():
    print("Testing Real-Time Threat Detection Engine...")
    detector = ThreatDetector()
    session = db_session()
    
    # Clean up old alerts before test
    session.query(ThreatAlert).delete()
    session.commit()
    
    # 1. Test Port Scan Detection
    print(" - Running Port Scan simulation...")
    src_ip = "192.168.1.100"
    for port in range(1, 25):
        pkt = {
            "source_ip": src_ip,
            "dest_ip": "10.0.0.1",
            "source_port": 1337,
            "dest_port": port,
            "protocol": "TCP",
            "length": 64,
            "info": "TCP SYN"
        }
        alerts = detector.analyze_packet(session, pkt)
        if alerts:
            print(f"   [!] Port Scan Alert Triggered: {alerts[0]['description']}")
            break
            
    # 2. Test SYN Flood Detection
    print(" - Running SYN Flood simulation...")
    src_ip = "192.168.1.101"
    for _ in range(35):
        pkt = {
            "source_ip": src_ip,
            "dest_ip": "10.0.0.1",
            "source_port": 1337,
            "dest_port": 80,
            "protocol": "TCP",
            "info": "SYN"
        }
        alerts = detector.analyze_packet(session, pkt)
        if alerts:
            print(f"   [!] SYN Flood Alert Triggered: {alerts[0]['description']}")
            break

    # 3. Test ICMP Flood Detection
    print(" - Running ICMP Flood simulation...")
    src_ip = "192.168.1.102"
    for _ in range(25):
        pkt = {
            "source_ip": src_ip,
            "dest_ip": "10.0.0.1",
            "source_port": None,
            "dest_port": None,
            "protocol": "ICMP",
            "info": "ICMP Echo Request"
        }
        alerts = detector.analyze_packet(session, pkt)
        if alerts:
            print(f"   [!] ICMP Flood Alert Triggered: {alerts[0]['description']}")
            break

    # 4. Test DNS Tunneling Detection
    print(" - Running DNS Tunneling simulation...")
    long_domain = "a" * 60 + ".com"
    pkt = {
        "source_ip": "192.168.1.103",
        "dest_ip": "8.8.8.8",
        "source_port": 5353,
        "dest_port": 53,
        "protocol": "DNS",
        "info": f"Query: {long_domain}"
    }
    alerts = detector.analyze_packet(session, pkt)
    if alerts:
        print(f"   [!] DNS Tunneling Alert Triggered: {alerts[0]['description']}")

    # 5. Test Beaconing Detection
    print(" - Running Beaconing simulation...")
    src_ip = "192.168.1.104"
    dst_ip = "8.8.8.8"
    detector.last_alert_time = {} # Clear alert cooldown tracking
    
    # We patch datetime in detector to simulate time spacing
    base_time = datetime.now(timezone.utc)
    fake_times = [base_time + timedelta(seconds=i*2) for i in range(10)]
    
    with patch('src.services.detector.datetime') as mock_datetime:
        # datetime is a subclass of object but mock_datetime needs standard fields
        mock_datetime.now.side_effect = fake_times
        mock_datetime.timezone = timezone
        mock_datetime.timedelta = timedelta
        
        for i in range(8):
            pkt = {
                "source_ip": src_ip,
                "dest_ip": dst_ip,
                "source_port": 4000,
                "dest_port": 80,
                "protocol": "TCP",
                "info": "TCP ACK"
            }
            alerts = detector.analyze_packet(session, pkt)
            if alerts:
                print(f"   [!] Beaconing Alert Triggered: {alerts[0]['description']}")
                break

    # Verify counts in DB
    alert_count = session.query(ThreatAlert).count()
    print(f"\nVerification Results: Seeding completed. Alert count in DB: {alert_count}")
    if alert_count >= 5:
        print("Threat Detection Verification PASSED.")
        session.close()
        sys.exit(0)
    else:
        print("Threat Detection Verification FAILED.")
        session.close()
        sys.exit(1)

if __name__ == "__main__":
    main()
