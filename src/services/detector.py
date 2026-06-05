import math
from datetime import datetime, timezone, timedelta
from collections import defaultdict
import json
from src.models import ThreatAlert

class ThreatDetector:
    """Real-time network traffic threat detection engine"""
    
    def __init__(self):
        # State tracking for sliding windows
        # format: ip -> list of (timestamp, value)
        self.port_scan_history = defaultdict(list)
        self.syn_flood_history = defaultdict(list)
        self.icmp_flood_history = defaultdict(list)
        self.dns_history = defaultdict(list)
        self.beacon_history = defaultdict(list)
        
        # Keep track of active alerts to prevent flooding duplicate alerts
        # (rule_name, source_ip) -> timestamp of last alert
        self.last_alert_time = {}
        self.alert_cooldown = timedelta(seconds=15)
        
    def analyze_packet(self, db_session, packet_data: dict) -> list:
        """Analyze packet data and return any triggered alerts"""
        triggered_alerts = []
        now = datetime.now(timezone.utc)
        
        src_ip = packet_data.get('source_ip')
        dst_ip = packet_data.get('dest_ip')
        src_port = packet_data.get('source_port')
        dst_port = packet_data.get('dest_port')
        protocol = packet_data.get('protocol', '').upper()
        length = packet_data.get('length', 0)
        info = packet_data.get('info', '')
        
        if not src_ip or src_ip == "Unknown" or src_ip == "Private Network":
            return triggered_alerts
            
        # Clean up old history (older than 15 seconds)
        cutoff = now - timedelta(seconds=15)
        self._prune_history(cutoff)
        
        # 1. Check Port Scanning Rule
        # A Port Scan is defined as targeting multiple unique ports from the same source IP in a short window.
        if dst_port is not None:
            self.port_scan_history[src_ip].append((now, dst_port))
            # Get unique ports targeted in last 10 seconds
            recent_ports = [port for ts, port in self.port_scan_history[src_ip] if ts > now - timedelta(seconds=10)]
            unique_ports = set(recent_ports)
            if len(unique_ports) > 15:
                alert = self._create_alert(
                    db_session,
                    rule_name="Port Scanning Activity",
                    severity="Medium",
                    source_ip=src_ip,
                    dest_ip=dst_ip,
                    mitre_tactic="Discovery",
                    mitre_technique="T1046 (Network Service Scanning)",
                    description=f"Host targeted {len(unique_ports)} unique ports in 10 seconds. Recent ports: {list(unique_ports)[:10]}...",
                    payload_snapshot=json.dumps({"targeted_ports": list(unique_ports)})
                )
                if alert:
                    triggered_alerts.append(alert)
                    # Clear history to reset trigger
                    self.port_scan_history[src_ip] = []
                    
        # 2. Check SYN Flood Rule
        # A SYN Flood is high frequency TCP SYN packets with incomplete handshakes.
        if protocol == "TCP":
            # Check flags in the info string or check raw if available
            is_syn = "[SYN]" in info or "SYN" in info
            is_ack = "[ACK]" in info or "ACK" in info
            
            if is_syn and not is_ack:
                self.syn_flood_history[(src_ip, dst_ip)].append(now)
                recent_syns = [ts for ts in self.syn_flood_history[(src_ip, dst_ip)] if ts > now - timedelta(seconds=5)]
                
                if len(recent_syns) > 30:
                    alert = self._create_alert(
                        db_session,
                        rule_name="SYN Flood DoS Attack",
                        severity="High",
                        source_ip=src_ip,
                        dest_ip=dst_ip,
                        mitre_tactic="Impact",
                        mitre_technique="T1498 (Network Denial of Service)",
                        description=f"Suspected SYN Flood: {len(recent_syns)} SYN requests in 5 seconds without completed handshakes.",
                        payload_snapshot=json.dumps({"syn_count": len(recent_syns), "protocol": "TCP"})
                    )
                    if alert:
                        triggered_alerts.append(alert)
                        self.syn_flood_history[(src_ip, dst_ip)] = []
                        
        # 3. Check ICMP Flood Rule
        # Excessive ICMP traffic from same host
        if protocol == "ICMP":
            self.icmp_flood_history[(src_ip, dst_ip)].append(now)
            recent_icmp = [ts for ts in self.icmp_flood_history[(src_ip, dst_ip)] if ts > now - timedelta(seconds=5)]
            
            if len(recent_icmp) > 20:
                alert = self._create_alert(
                    db_session,
                    rule_name="ICMP Flood DoS Attack",
                    severity="Medium",
                    source_ip=src_ip,
                    dest_ip=dst_ip,
                    mitre_tactic="Impact",
                    mitre_technique="T1498 (Network Denial of Service)",
                    description=f"Suspected ICMP Flood: {len(recent_icmp)} packets in 5 seconds to destination host.",
                    payload_snapshot=json.dumps({"icmp_count": len(recent_icmp), "protocol": "ICMP"})
                )
                if alert:
                    triggered_alerts.append(alert)
                    self.icmp_flood_history[(src_ip, dst_ip)] = []
                    
        # 4. Check DNS Tunneling Indicators
        # DNS query with long strings or high frequency
        if protocol == "DNS" or "DNS" in info:
            query_domain = ""
            if "Query:" in info:
                try:
                    query_domain = info.split("Query:")[1].strip()
                except IndexError:
                    pass
            elif "Response:" not in info:
                query_domain = info
                
            if query_domain:
                # Long domain queries indicating data exfiltration
                clean_domain = query_domain.rstrip('.')
                if len(clean_domain) > 55:
                    alert = self._create_alert(
                        db_session,
                        rule_name="DNS Tunneling Indicator",
                        severity="High",
                        source_ip=src_ip,
                        dest_ip=dst_ip,
                        mitre_tactic="Command and Control / Exfiltration",
                        mitre_technique="T1071.004 (Application Layer Protocol: DNS APIs)",
                        description=f"DNS query length ({len(clean_domain)} chars) exceeds normal threshold: {clean_domain}",
                        payload_snapshot=json.dumps({"query": clean_domain, "length": len(clean_domain)})
                    )
                    if alert:
                        triggered_alerts.append(alert)
                        
                # High DNS request rate
                self.dns_history[src_ip].append(now)
                recent_dns = [ts for ts in self.dns_history[src_ip] if ts > now - timedelta(seconds=5)]
                if len(recent_dns) > 25:
                    alert = self._create_alert(
                        db_session,
                        rule_name="High DNS Request Rate",
                        severity="Low",
                        source_ip=src_ip,
                        dest_ip=dst_ip,
                        mitre_tactic="Command and Control",
                        mitre_technique="T1071 (Application Layer Protocol)",
                        description=f"High frequency DNS queries: {len(recent_dns)} queries in 5 seconds.",
                        payload_snapshot=json.dumps({"dns_count": len(recent_dns)})
                    )
                    if alert:
                        triggered_alerts.append(alert)
                        self.dns_history[src_ip] = []
                        
        # 5. Check Suspicious Beaconing (C2 Communication)
        # Periodic outbound connection to the same external IP & Port.
        if dst_ip and dst_port:
            conn_key = (src_ip, dst_ip, dst_port)
            self.beacon_history[conn_key].append(now)
            
            recent_conns = [ts for ts in self.beacon_history[conn_key] if ts > now - timedelta(seconds=15)]
            if len(recent_conns) >= 6:
                # Calculate intervals
                intervals = []
                for i in range(1, len(recent_conns)):
                    diff = (recent_conns[i] - recent_conns[i-1]).total_seconds()
                    intervals.append(diff)
                    
                # Calculate standard deviation
                if len(intervals) >= 5:
                    mean_val = sum(intervals) / len(intervals)
                    variance = sum((x - mean_val) ** 2 for x in intervals) / len(intervals)
                    std_dev = math.sqrt(variance)
                    
                    # If std_dev is very small, intervals are highly regular (beaconing)
                    # Exclude immediate rapid fires (interval < 0.2s) which are just transfers
                    if std_dev < 0.7 and mean_val > 0.5:
                        alert = self._create_alert(
                            db_session,
                            rule_name="Suspicious Outbound Beaconing",
                            severity="High",
                            source_ip=src_ip,
                            dest_ip=dst_ip,
                            mitre_tactic="Command and Control",
                            mitre_technique="T1071 (Application Layer Protocol)",
                            description=f"Periodic network communication detected. Connections occur every {mean_val:.2f}s (std_dev={std_dev:.3f}s).",
                            payload_snapshot=json.dumps({"mean_interval_seconds": mean_val, "std_dev": std_dev, "port": dst_port})
                        )
                        if alert:
                            triggered_alerts.append(alert)
                            self.beacon_history[conn_key] = []
                            
        return triggered_alerts
        
    def _create_alert(self, db_session, rule_name, severity, source_ip, dest_ip, 
                      mitre_tactic, mitre_technique, description, payload_snapshot) -> dict:
        """Create and save alert with cooldown tracking"""
        now = datetime.now(timezone.utc)
        cooldown_key = (rule_name, source_ip)
        
        # Check cooldown
        if cooldown_key in self.last_alert_time:
            if now - self.last_alert_time[cooldown_key] < self.alert_cooldown:
                return None
                
        self.last_alert_time[cooldown_key] = now
        
        try:
            alert = ThreatAlert(
                timestamp=now,
                rule_name=rule_name,
                severity=severity,
                source_ip=source_ip,
                dest_ip=dest_ip,
                mitre_tactic=mitre_tactic,
                mitre_technique=mitre_technique,
                description=description,
                payload_snapshot=payload_snapshot
            )
            db_session.add(alert)
            db_session.commit()
            return alert.to_dict()
        except Exception as e:
            db_session.rollback()
            print(f"Error creating IDS alert: {e}")
            return {
                "timestamp": now.isoformat(),
                "rule_name": rule_name,
                "severity": severity,
                "source_ip": source_ip,
                "dest_ip": dest_ip,
                "mitre_tactic": mitre_tactic,
                "mitre_technique": mitre_technique,
                "description": description,
                "payload_snapshot": payload_snapshot
            }
            
    def _prune_history(self, cutoff):
        """Clean up state history structures to prevent memory growth"""
        for src in list(self.port_scan_history.keys()):
            self.port_scan_history[src] = [(ts, val) for ts, val in self.port_scan_history[src] if ts > cutoff]
            if not self.port_scan_history[src]:
                del self.port_scan_history[src]
                
        for key in list(self.syn_flood_history.keys()):
            self.syn_flood_history[key] = [ts for ts in self.syn_flood_history[key] if ts > cutoff]
            if not self.syn_flood_history[key]:
                del self.syn_flood_history[key]
                
        for key in list(self.icmp_flood_history.keys()):
            self.icmp_flood_history[key] = [ts for ts in self.icmp_flood_history[key] if ts > cutoff]
            if not self.icmp_flood_history[key]:
                del self.icmp_flood_history[key]
                
        for src in list(self.dns_history.keys()):
            self.dns_history[src] = [ts for ts in self.dns_history[src] if ts > cutoff]
            if not self.dns_history[src]:
                del self.dns_history[src]
                
        for key in list(self.beacon_history.keys()):
            self.beacon_history[key] = [ts for ts in self.beacon_history[key] if ts > cutoff]
            if not self.beacon_history[key]:
                del self.beacon_history[key]
