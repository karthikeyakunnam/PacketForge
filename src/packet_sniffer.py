#!/usr/bin/env python3
"""
Packet Sniffer - Advanced Network Traffic Analyzer
Educational cybersecurity tool for real-time packet capture and analysis

Author: Samuel Tan
License: MIT
Refactored for PacketForge NTA Platform
"""

import socket
import struct
import threading
import time
import json
import csv
import os
import sys
from datetime import datetime, timezone
from collections import defaultdict, Counter
from dataclasses import dataclass, asdict
from typing import Dict, List, Optional, Tuple, Any
import argparse

try:
    from scapy.all import *
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.http import HTTPRequest, HTTPResponse
    from scapy.layers.dns import DNS
    from scapy.layers.l2 import Ether, ARP
    SCAPY_AVAILABLE = True
except ImportError:
    print("Warning: Scapy not installed. Limited functionality available.")
    SCAPY_AVAILABLE = False

# Import database models and engines
from src.database import db_session
from src.models import PacketRecord, NetworkFlow, ProtocolTelemetry
from src.services.geoip import get_geoip_info
from src.services.threat_intel import check_ip_reputation
from src.services.detector import ThreatDetector
from src.services.assets import update_asset_inventory

@dataclass
class PacketInfo:
    """Data structure for parsed packet information"""
    timestamp: str
    source_ip: str
    dest_ip: str
    source_port: Optional[int]
    dest_port: Optional[int]
    protocol: str
    length: int
    info: str
    raw_data: Optional[str] = None
    country: Optional[str] = None
    asn: Optional[str] = None

class PacketStatistics:
    """Real-time packet statistics tracker (keeps local counters for CLI compatibility)"""
    
    def __init__(self):
        self.reset()
    
    def reset(self):
        """Reset all statistics"""
        self.total_packets = 0
        self.protocol_counts = Counter()
        self.ip_sources = Counter()
        self.ip_destinations = Counter()
        self.port_activity = Counter()
        self.start_time = time.time()
        self.packet_sizes = []
    
    def update(self, packet_info: PacketInfo):
        """Update statistics with new packet"""
        self.total_packets += 1
        self.protocol_counts[packet_info.protocol] += 1
        self.ip_sources[packet_info.source_ip] += 1
        self.ip_destinations[packet_info.dest_ip] += 1
        self.packet_sizes.append(packet_info.length)
        
        if packet_info.source_port:
            self.port_activity[packet_info.source_port] += 1
        if packet_info.dest_port:
            self.port_activity[packet_info.dest_port] += 1
    
    def get_summary(self) -> Dict[str, Any]:
        """Get current statistics summary"""
        runtime = time.time() - self.start_time
        avg_size = sum(self.packet_sizes) / len(self.packet_sizes) if self.packet_sizes else 0
        
        return {
            "total_packets": self.total_packets,
            "runtime_seconds": round(runtime, 2),
            "packets_per_second": round(self.total_packets / runtime, 2) if runtime > 0 else 0,
            "average_packet_size": round(avg_size, 2),
            "protocols": dict(self.protocol_counts.most_common(10)),
            "top_sources": dict(self.ip_sources.most_common(10)),
            "top_destinations": dict(self.ip_destinations.most_common(10)),
            "active_ports": dict(self.port_activity.most_common(10))
        }

class PacketSniffer:
    """Main packet sniffer class with real-time database-backed analysis"""
    
    def __init__(self, interface=None, output_file=None, packet_count=0, 
                 filter_protocol=None, real_time=True):
        self.interface = interface
        self.output_file = output_file
        self.packet_count = packet_count
        self.filter_protocol = filter_protocol
        self.real_time = real_time
        self.captured_packets = []
        self.statistics = PacketStatistics()
        self.running = False
        
        # Threat detector instance
        self.detector = ThreatDetector()
        
        # Active NetFlow flows tracker: 5-tuple -> [start_time, end_time, packet_count, byte_count]
        self.active_flows = {}
        self.last_flow_flush = time.time()
        self.packet_batch = []
        self.alert_callback = None # Set by web sockets/SSE for streaming triggers
        
        # Protocol mapping
        self.protocol_map = {
            1: "ICMP",
            6: "TCP", 
            17: "UDP",
            50: "ESP",
            51: "AH"
        }
        
        if not SCAPY_AVAILABLE:
            print("Error: Scapy is required for packet capture functionality.")
            print("Install with: pip install scapy")
            sys.exit(1)
    
    def get_available_interfaces(self) -> List[str]:
        """Get list of available network interfaces"""
        try:
            return get_if_list()
        except:
            return []
    
    def select_interface(self) -> str:
        """Interactive interface selection"""
        interfaces = self.get_available_interfaces()
        
        if not interfaces:
            print("No network interfaces found!")
            return None
        
        print("\nAvailable Network Interfaces:")
        print("-" * 40)
        for i, iface in enumerate(interfaces, 1):
            try:
                ip = get_if_addr(iface)
                print(f"{i}. {iface} ({ip})")
            except:
                print(f"{i}. {iface}")
        
        while True:
            try:
                choice = input(f"\nSelect interface (1-{len(interfaces)}): ").strip()
                if choice.lower() == 'q':
                    return None
                
                idx = int(choice) - 1
                if 0 <= idx < len(interfaces):
                    return interfaces[idx]
                else:
                    print("Invalid selection. Try again.")
            except (ValueError, KeyboardInterrupt):
                print("\nOperation cancelled.")
                return None
    
    def parse_packet_scapy(self, packet) -> Optional[PacketInfo]:
        """Parse packet using Scapy with L2/L3 protocol breakdowns"""
        try:
            timestamp_dt = datetime.now(timezone.utc)
            timestamp_str = timestamp_dt.strftime("%H:%M:%S.%f")[:-3]
            
            source_ip = dest_ip = "Unknown"
            source_port = dest_port = None
            protocol = "Unknown"
            info = ""
            length = len(packet)
            
            mac_src = None
            if packet.haslayer(Ether):
                mac_src = packet[Ether].src
            
            # ARP layer
            if packet.haslayer(ARP):
                arp = packet[ARP]
                protocol = "ARP"
                source_ip = arp.psrc
                dest_ip = arp.pdst
                info = f"ARP Who has {arp.pdst}? Tell {arp.psrc}" if arp.op == 1 else f"ARP {arp.psrc} is at {arp.hwsrc}"
                
            # IP layer
            elif packet.haslayer(IP):
                ip_layer = packet[IP]
                source_ip = ip_layer.src
                dest_ip = ip_layer.dst
                protocol = self.protocol_map.get(ip_layer.proto, f"Proto-{ip_layer.proto}")
                
                # TCP Layer
                if packet.haslayer(TCP):
                    tcp_layer = packet[TCP]
                    source_port = int(tcp_layer.sport)
                    dest_port = int(tcp_layer.dport)
                    protocol = "TCP"
                    
                    # HTTP parsing
                    if packet.haslayer(HTTPRequest):
                        http = packet[HTTPRequest]
                        method = http.Method.decode(errors='ignore') if http.Method else "GET"
                        host = http.Host.decode(errors='ignore') if http.Host else "Unknown"
                        path = http.Path.decode(errors='ignore') if http.Path else "/"
                        info = f"HTTP Request: {method} {host}{path}"
                        protocol = "HTTP"
                    elif packet.haslayer(HTTPResponse):
                        http = packet[HTTPResponse]
                        status = http.Status_Code.decode(errors='ignore') if http.Status_Code else "200"
                        info = f"HTTP Response: Status {status}"
                        protocol = "HTTP"
                    else:
                        flags = self._get_tcp_flags(tcp_layer)
                        info = f"TCP {source_port} -> {dest_port} [{flags}] Seq={tcp_layer.seq}"
                        
                        # Handle HTTPS based on port standard
                        if source_port == 443 or dest_port == 443:
                            protocol = "HTTPS"
                            info = f"HTTPS Connection {source_port} -> {dest_port}"
                
                # UDP Layer
                elif packet.haslayer(UDP):
                    udp_layer = packet[UDP]
                    source_port = int(udp_layer.sport)
                    dest_port = int(udp_layer.dport)
                    protocol = "UDP"
                    
                    # DNS parsing
                    if packet.haslayer(DNS):
                        dns = packet[DNS]
                        protocol = "DNS"
                        if dns.qr == 0:  # Query
                            qname = dns.qd.qname.decode(errors='ignore') if dns.qd else "Unknown"
                            info = f"DNS Query: {qname}"
                        else:  # Response
                            info = f"DNS Response: {dns.ancount} answers"
                    else:
                        info = f"UDP {source_port} -> {dest_port} Len={len(udp_layer.payload)}"
                        
                        # Port fallbacks
                        if source_port == 53 or dest_port == 53:
                            protocol = "DNS"
                            
                # ICMP Layer
                elif packet.haslayer(ICMP):
                    icmp = packet[ICMP]
                    protocol = "ICMP"
                    info = f"ICMP Type={icmp.type} Code={icmp.code}"
            
            # Base parse complete
            packet_info = PacketInfo(
                timestamp=timestamp_str,
                source_ip=source_ip,
                dest_ip=dest_ip,
                source_port=source_port,
                dest_port=dest_port,
                protocol=protocol,
                length=length,
                info=info,
                raw_data=bytes(packet).hex() if hasattr(packet, '__bytes__') else None
            )
            
            # Enrich packet in database thread session
            db = db_session()
            try:
                # 1. Geo-IP enrichment
                geo = get_geoip_info(db, source_ip)
                packet_info.country = geo.get("country", "Unknown")
                packet_info.asn = geo.get("asn", "N/A")
                
                # 2. Check threat reputation
                threat = check_ip_reputation(db, source_ip)
                if threat.get("is_malicious"):
                    packet_info.info = f"[MALICIOUS IP DETECTED] " + packet_info.info
                
                # 3. Dynamic Asset Inventory Update
                # Detect SYN-ACK server response
                is_server = False
                if protocol == "TCP" and packet.haslayer(TCP):
                    tcp_layer = packet[TCP]
                    # Check for SYN-ACK flags (0x12)
                    is_server = (tcp_layer.flags & 0x02) and (tcp_layer.flags & 0x10)
                
                update_asset_inventory(db, source_ip, mac=mac_src, port=source_port, is_server_response=is_server)
                
                # 4. Save to Database Packet table
                record = PacketRecord(
                    timestamp=timestamp_dt,
                    source_ip=source_ip,
                    dest_ip=dest_ip,
                    source_port=source_port,
                    dest_port=dest_port,
                    protocol=protocol,
                    length=length,
                    info=packet_info.info,
                    raw_data=packet_info.raw_data,
                    country=packet_info.country,
                    asn=packet_info.asn
                )
                db.add(record)
                db.commit()
                
                # 5. Run Threat Detection Rules
                alerts = self.detector.analyze_packet(db, asdict(packet_info))
                if alerts and self.alert_callback:
                    for alert in alerts:
                        self.alert_callback(alert)
                        
                # 6. Update Network Flow Aggregation
                self._update_flow(db, source_ip, dest_ip, source_port or 0, dest_port or 0, protocol, length, timestamp_dt)
                
                # 7. Update Protocol Stats Telemetry in batch
                self._update_telemetry(db, protocol)
                
            except Exception as dbe:
                db.rollback()
                print(f"Database error during packet parsing: {dbe}")
            finally:
                db.close()
                
            return packet_info
            
        except Exception as e:
            print(f"Error parsing packet: {e}")
            return None
            
    def _update_flow(self, db, src_ip, dst_ip, src_port, dst_port, protocol, length, timestamp):
        """Update or insert flow aggregation mapping"""
        flow_key = (src_ip, dst_ip, src_port, dst_port, protocol)
        if flow_key in self.active_flows:
            flow_data = self.active_flows[flow_key]
            flow_data['end_time'] = timestamp
            flow_data['packet_count'] += 1
            flow_data['bytes'] += length
        else:
            self.active_flows[flow_key] = {
                'start_time': timestamp,
                'end_time': timestamp,
                'packet_count': 1,
                'bytes': length
            }
            
        # Flush to database flows table periodically
        now_time = time.time()
        if now_time - self.last_flow_flush > 5.0 or len(self.active_flows) > 100:
            self._flush_flows(db)
            self.last_flow_flush = now_time
            
    def _flush_flows(self, db):
        """Flush in-memory NetFlow records to database table"""
        for flow_key, flow_data in list(self.active_flows.items()):
            src_ip, dst_ip, src_port, dst_port, protocol = flow_key
            duration = (flow_data['end_time'] - flow_data['start_time']).total_seconds()
            
            # Check if this flow already exists in database
            existing = db.query(NetworkFlow).filter(
                NetworkFlow.source_ip == src_ip,
                NetworkFlow.dest_ip == dst_ip,
                NetworkFlow.source_port == src_port,
                NetworkFlow.dest_port == dst_port,
                NetworkFlow.protocol == protocol
            ).first()
            
            if existing:
                existing.packet_count += flow_data['packet_count']
                existing.bytes += flow_data['bytes']
                existing.end_time = flow_data['end_time']
                existing.duration = (existing.end_time - existing.start_time).total_seconds()
            else:
                new_flow = NetworkFlow(
                    source_ip=src_ip,
                    dest_ip=dst_ip,
                    source_port=src_port,
                    dest_port=dst_port,
                    protocol=protocol,
                    packet_count=flow_data['packet_count'],
                    bytes=flow_data['bytes'],
                    start_time=flow_data['start_time'],
                    end_time=flow_data['end_time'],
                    duration=duration
                )
                db.add(new_flow)
        try:
            db.commit()
            self.active_flows.clear()
        except Exception as e:
            db.rollback()
            print(f"Error flushing NetFlow aggregates: {e}")
            
    def _update_telemetry(self, db, protocol):
        """Update Protocol stats distribution table"""
        # Save a new stats log entry periodically (every 10 packets to limit writes)
        self.packet_batch.append(protocol)
        if len(self.packet_batch) >= 10:
            counts = Counter(self.packet_batch)
            self.packet_batch.clear()
            
            latest = db.query(ProtocolTelemetry).order_by(ProtocolTelemetry.timestamp.desc()).first()
            
            tcp = counts.get("TCP", 0) + counts.get("HTTPS", 0)
            udp = counts.get("UDP", 0)
            dns = counts.get("DNS", 0)
            icmp = counts.get("ICMP", 0)
            http = counts.get("HTTP", 0)
            https = counts.get("HTTPS", 0)
            arp = counts.get("ARP", 0)
            other = sum(counts.values()) - (tcp + udp + dns + icmp + http + https + arp)
            
            if latest:
                new_telemetry = ProtocolTelemetry(
                    tcp_count=latest.tcp_count + tcp,
                    udp_count=latest.udp_count + udp,
                    dns_count=latest.dns_count + dns,
                    icmp_count=latest.icmp_count + icmp,
                    http_count=latest.http_count + http,
                    https_count=latest.https_count + https,
                    arp_count=latest.arp_count + arp,
                    other_count=latest.other_count + max(0, other),
                    total_packets=latest.total_packets + 10
                )
            else:
                new_telemetry = ProtocolTelemetry(
                    tcp_count=tcp, udp_count=udp, dns_count=dns, icmp_count=icmp,
                    http_count=http, https_count=https, arp_count=arp, other_count=max(0, other),
                    total_packets=10
                )
            db.add(new_telemetry)
            db.commit()
            
    def _get_tcp_flags(self, tcp_layer) -> str:
        """Get TCP flags as string"""
        flags = []
        if tcp_layer.flags & 0x01: flags.append("FIN")
        if tcp_layer.flags & 0x02: flags.append("SYN")
        if tcp_layer.flags & 0x04: flags.append("RST")
        if tcp_layer.flags & 0x08: flags.append("PSH")
        if tcp_layer.flags & 0x10: flags.append("ACK")
        if tcp_layer.flags & 0x20: flags.append("URG")
        return ",".join(flags) if flags else "None"
    
    def packet_handler(self, packet):
        """Handle captured packets"""
        packet_info = self.parse_packet_scapy(packet)
        if not packet_info:
            return
        
        # Apply protocol filter
        if self.filter_protocol and packet_info.protocol.lower() != self.filter_protocol.lower():
            return
        
        # Store packet in memory for CLI display / pagination
        self.captured_packets.append(packet_info)
        self.statistics.update(packet_info)
        
        # Real-time display for CLI
        if self.real_time:
            self._display_packet_realtime(packet_info)
        
        # Check packet count limit
        if self.packet_count > 0 and len(self.captured_packets) >= self.packet_count:
            self.stop_capture()
    
    def _display_packet_realtime(self, packet_info: PacketInfo):
        """Display packet in real-time"""
        color_map = {
            "TCP": "\033[94m",    # Blue
            "UDP": "\033[92m",    # Green
            "ICMP": "\033[93m",   # Yellow
            "DNS": "\033[95m",    # Magenta
            "ARP": "\033[90m",    # Grey
            "HTTPS": "\033[36m",  # Cyan
        }
        
        color = color_map.get(packet_info.protocol, "\033[0m")
        reset = "\033[0m"
        
        print(f"{color}[{packet_info.timestamp}] {packet_info.protocol:<6} "
              f"{packet_info.source_ip:<15} -> {packet_info.dest_ip:<15} "
              f"({packet_info.length:4d}B) {packet_info.info}{reset}")
    
    def start_capture(self):
        """Start packet capture"""
        if not self.interface:
            self.interface = self.select_interface()
            if not self.interface:
                print("No interface selected. Exiting.")
                return
        
        print(f"\n[*] Starting PacketForge backend packet capture on: {self.interface}")
        print(f"[*] Filter: {self.filter_protocol or 'All protocols'}")
        print("[*] Press Ctrl+C to stop capture\n")
        
        self.running = True
        
        try:
            # Start statistics display thread for CLI
            if self.real_time:
                stats_thread = threading.Thread(target=self._display_statistics_loop)
                stats_thread.daemon = True
                stats_thread.start()
            
            # Start packet capture with Scapy
            sniff(iface=self.interface, prn=self.packet_handler, store=0, stop_filter=lambda x: not self.running)
            
        except KeyboardInterrupt:
            print("\n[*] Capture interrupted by user")
        except PermissionError:
            print("Error: Permission denied. Try running as administrator/root.")
        except Exception as e:
            print(f"Error during capture: {e}")
        finally:
            self.stop_capture()
    
    def stop_capture(self):
        """Stop packet capture"""
        if not self.running:
            return
        self.running = False
        print(f"\n[*] Capture stopped. Total packets: {len(self.captured_packets)}")
        
        # Save to file if specified in CLI
        if self.output_file:
            self.save_packets()
        
        # Flush remaining flows to DB
        db = db_session()
        try:
            self._flush_flows(db)
        except Exception as e:
            print(f"Error flushing flow database on stop: {e}")
        finally:
            db.close()
            
        # Display final statistics for CLI
        if self.real_time:
            self.display_statistics()
    
    def _display_statistics_loop(self):
        """Display statistics in real-time loop"""
        while self.running:
            try:
                time.sleep(5)  # Update every 5 seconds
                if self.statistics.total_packets > 0:
                    stats = self.statistics.get_summary()
                    print(f"\n[Stats] Packets: {stats['total_packets']} | "
                          f"Rate: {stats['packets_per_second']:.1f}/s | "
                          f"Runtime: {stats['runtime_seconds']}s")
            except:
                break
    
    def display_statistics(self):
        """Display comprehensive packet statistics"""
        if not self.captured_packets:
            print("No packets captured.")
            return
        
        stats = self.statistics.get_summary()
        
        print("\n" + "="*60)
        print("PACKETFORGE CAPTURE STATISTICS")
        print("="*60)
        
        print(f"Total Packets Captured: {stats['total_packets']}")
        print(f"Capture Duration: {stats['runtime_seconds']} seconds")
        print(f"Average Rate: {stats['packets_per_second']} packets/second")
        print(f"Average Packet Size: {stats['average_packet_size']} bytes")
        
        print(f"\nProtocol Distribution:")
        for protocol, count in stats['protocols'].items():
            percentage = (count / stats['total_packets']) * 100
            print(f"  {protocol:<8}: {count:4d} ({percentage:5.1f}%)")
        
        print(f"\nTop Source IPs:")
        for ip, count in stats['top_sources'].items():
            print(f"  {ip:<15}: {count:4d} packets")
        
        print(f"\nTop Destination IPs:")
        for ip, count in stats['top_destinations'].items():
            print(f"  {ip:<15}: {count:4d} packets")
        
        print(f"\nActive Ports:")
        for port, count in stats['active_ports'].items():
            print(f"  Port {port:<5}: {count:4d} packets")
    
    def save_packets(self):
        """Save captured packets to file (CSV/JSON/Txt)"""
        if not self.captured_packets:
            print("No packets to save.")
            return
        
        file_ext = os.path.splitext(self.output_file)[1].lower()
        
        try:
            if file_ext == '.json':
                self._save_json()
            elif file_ext == '.csv':
                self._save_csv()
            else:
                self._save_text()
            print(f"[*] Packets saved to: {self.output_file}")
        except Exception as e:
            print(f"Error saving packets: {e}")
            
    def _save_json(self):
        with open(self.output_file, 'w') as f:
            json.dump({
                "capture_info": {
                    "timestamp": datetime.now().isoformat(),
                    "interface": self.interface,
                    "total_packets": len(self.captured_packets),
                    "filter": self.filter_protocol
                },
                "statistics": self.statistics.get_summary(),
                "packets": [asdict(p) for p in self.captured_packets]
            }, f, indent=2)
            
    def _save_csv(self):
        with open(self.output_file, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['Timestamp', 'Source IP', 'Dest IP', 'Source Port', 
                           'Dest Port', 'Protocol', 'Length', 'Info', 'Country', 'ASN'])
            for p in self.captured_packets:
                writer.writerow([
                    p.timestamp, p.source_ip, p.dest_ip, p.source_port, p.dest_port,
                    p.protocol, p.length, p.info, p.country, p.asn
                ])
                
    def _save_text(self):
        with open(self.output_file, 'w') as f:
            f.write("PACKET CAPTURE REPORT\n" + "="*50 + "\n\n")
            stats = self.statistics.get_summary()
            f.write(f"Total Packets: {stats['total_packets']}\n")
            f.write(f"Duration: {stats['runtime_seconds']}s\n")
            f.write("PACKETS LIST:\n" + "-"*50 + "\n")
            for i, p in enumerate(self.captured_packets, 1):
                f.write(f"{i}. [{p.timestamp}] {p.protocol:<6} {p.source_ip}:{p.source_port or 0} -> {p.dest_ip}:{p.dest_port or 0} ({p.length}B) {p.info}\n")

def main():
    """Main CLI Entrypoint (Preserved structure)"""
    parser = argparse.ArgumentParser(description="PacketForge Network Traffic Analyzer CLI")
    parser.add_argument('-i', '--interface', help='Network interface to capture on')
    parser.add_argument('-c', '--count', type=int, default=0, help='Number of packets to capture')
    parser.add_argument('-p', '--protocol', choices=['tcp', 'udp', 'icmp'], help='Filter protocol')
    parser.add_argument('-o', '--output', help='Output file (.json, .csv, .txt)')
    parser.add_argument('--quiet', action='store_true', help='Disable stdout display')
    parser.add_argument('--list-interfaces', action='store_true', help='List available interfaces')
    
    args = parser.parse_args()
    
    if args.list_interfaces:
        sniffer = PacketSniffer()
        interfaces = sniffer.get_available_interfaces()
        print("Available Interfaces:")
        for idx, iface in enumerate(interfaces, 1):
            try:
                print(f"{idx}. {iface} ({get_if_addr(iface)})")
            except:
                print(f"{idx}. {iface}")
        return
        
    sniffer = PacketSniffer(
        interface=args.interface,
        output_file=args.output,
        packet_count=args.count,
        filter_protocol=args.protocol,
        real_time=not args.quiet
    )
    
    try:
        # DB Initialization
        from src.database import init_db
        init_db()
        sniffer.start_capture()
    except KeyboardInterrupt:
        print("\nAborted.")

if __name__ == "__main__":
    main()