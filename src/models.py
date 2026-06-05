from sqlalchemy import Column, Integer, String, Boolean, DateTime, Float, BigInteger, Text, JSON, func
from src.database import Base

class User(Base):
    """User Model for Auth & RBAC"""
    __tablename__ = 'users'
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String(50), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(15), nullable=False, default="Viewer")
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    
    def to_dict(self):
        return {
            "id": self.id,
            "username": self.username,
            "role": self.role,
            "created_at": self.created_at.isoformat() if self.created_at else None
        }

class PacketRecord(Base):
    """Sniffed Packet Logs"""
    __tablename__ = 'packets'
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, index=True)
    source_ip = Column(String(45), nullable=False, index=True)
    dest_ip = Column(String(45), nullable=False, index=True)
    source_port = Column(Integer, nullable=True)
    dest_port = Column(Integer, nullable=True)
    protocol = Column(String(15), nullable=False, index=True)
    length = Column(Integer, nullable=False)
    info = Column(Text, nullable=True)
    raw_data = Column(Text, nullable=True)
    country = Column(String(100), nullable=True)
    asn = Column(String(100), nullable=True)

    def to_dict(self):
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if hasattr(self.timestamp, 'isoformat') else str(self.timestamp),
            "source_ip": self.source_ip,
            "dest_ip": self.dest_ip,
            "source_port": self.source_port,
            "dest_port": self.dest_port,
            "protocol": self.protocol,
            "length": self.length,
            "info": self.info,
            "raw_data": self.raw_data,
            "country": self.country,
            "asn": self.asn
        }

class NetworkFlow(Base):
    """Aggregated Session Flows (NetFlow-style)"""
    __tablename__ = 'flows'
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    source_ip = Column(String(45), nullable=False, index=True)
    dest_ip = Column(String(45), nullable=False, index=True)
    source_port = Column(Integer, nullable=False)
    dest_port = Column(Integer, nullable=False)
    protocol = Column(String(15), nullable=False, index=True)
    packet_count = Column(Integer, nullable=False, default=1)
    bytes = Column(BigInteger, nullable=False, default=0)
    duration = Column(Float, nullable=False, default=0.0)
    start_time = Column(DateTime(timezone=True), nullable=False)
    end_time = Column(DateTime(timezone=True), nullable=False)

    def to_dict(self):
        return {
            "id": self.id,
            "source_ip": self.source_ip,
            "dest_ip": self.dest_ip,
            "source_port": self.source_port,
            "dest_port": self.dest_port,
            "protocol": self.protocol,
            "packet_count": self.packet_count,
            "bytes": self.bytes,
            "duration": round(self.duration, 3),
            "start_time": self.start_time.isoformat() if hasattr(self.start_time, 'isoformat') else str(self.start_time),
            "end_time": self.end_time.isoformat() if hasattr(self.end_time, 'isoformat') else str(self.end_time)
        }

class ThreatIP(Base):
    """Threat Intelligence Cache"""
    __tablename__ = 'threats'
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    ip_address = Column(String(45), unique=True, nullable=False, index=True)
    is_malicious = Column(Boolean, nullable=False, default=False)
    abuse_score = Column(Integer, nullable=True)
    otx_pulses_count = Column(Integer, nullable=True)
    virustotal_positives = Column(Integer, nullable=True)
    country = Column(String(100), nullable=True)
    isp = Column(String(150), nullable=True)
    last_checked = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    def to_dict(self):
        return {
            "id": self.id,
            "ip_address": self.ip_address,
            "is_malicious": self.is_malicious,
            "abuse_score": self.abuse_score,
            "otx_pulses_count": self.otx_pulses_count,
            "virustotal_positives": self.virustotal_positives,
            "country": self.country,
            "isp": self.isp,
            "last_checked": self.last_checked.isoformat() if self.last_checked else None
        }

class GeoIPCache(Base):
    """Geo-IP enrichment mapping cache"""
    __tablename__ = 'geoip_data'
    
    ip_address = Column(String(45), primary_key=True, index=True)
    country = Column(String(100), nullable=True)
    city = Column(String(100), nullable=True)
    asn = Column(String(100), nullable=True)
    isp = Column(String(150), nullable=True)
    latitude = Column(Float, nullable=True)
    longitude = Column(Float, nullable=True)
    last_updated = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    def to_dict(self):
        return {
            "ip_address": self.ip_address,
            "country": self.country,
            "city": self.city,
            "asn": self.asn,
            "isp": self.isp,
            "latitude": self.latitude,
            "longitude": self.longitude,
            "last_updated": self.last_updated.isoformat() if self.last_updated else None
        }

class ProtocolTelemetry(Base):
    """Protocol distribution logs for trends"""
    __tablename__ = 'protocol_stats'
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    tcp_count = Column(Integer, nullable=False, default=0)
    udp_count = Column(Integer, nullable=False, default=0)
    dns_count = Column(Integer, nullable=False, default=0)
    icmp_count = Column(Integer, nullable=False, default=0)
    http_count = Column(Integer, nullable=False, default=0)
    https_count = Column(Integer, nullable=False, default=0)
    arp_count = Column(Integer, nullable=False, default=0)
    other_count = Column(Integer, nullable=False, default=0)
    total_packets = Column(Integer, nullable=False, default=0)

    def to_dict(self):
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "tcp_count": self.tcp_count,
            "udp_count": self.udp_count,
            "dns_count": self.dns_count,
            "icmp_count": self.icmp_count,
            "http_count": self.http_count,
            "https_count": self.https_count,
            "arp_count": self.arp_count,
            "other_count": self.other_count,
            "total_packets": self.total_packets
        }

class ThreatAlert(Base):
    """IDS alerts (Port scans, SYN Floods, Beaconing, DNS tunneling)"""
    __tablename__ = 'alerts'
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, index=True)
    rule_name = Column(String(100), nullable=False)
    severity = Column(String(15), nullable=False)
    source_ip = Column(String(45), nullable=False, index=True)
    dest_ip = Column(String(45), nullable=True)
    mitre_tactic = Column(String(100), nullable=True)
    mitre_technique = Column(String(100), nullable=True)
    description = Column(Text, nullable=False)
    payload_snapshot = Column(Text, nullable=True)

    def to_dict(self):
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if hasattr(self.timestamp, 'isoformat') else str(self.timestamp),
            "rule_name": self.rule_name,
            "severity": self.severity,
            "source_ip": self.source_ip,
            "dest_ip": self.dest_ip,
            "mitre_tactic": self.mitre_tactic,
            "mitre_technique": self.mitre_technique,
            "description": self.description,
            "payload_snapshot": self.payload_snapshot
        }

class AssetDevice(Base):
    """Asset Inventory Tracker"""
    __tablename__ = 'assets'
    
    ip_address = Column(String(45), primary_key=True, index=True)
    mac_address = Column(String(17), nullable=True)
    hostname = Column(String(255), nullable=True)
    open_ports = Column(JSON, nullable=True, default=list) # List of ports (JSON compatibility)
    first_seen = Column(DateTime(timezone=True), server_default=func.now())
    last_seen = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    def to_dict(self):
        return {
            "ip_address": self.ip_address,
            "mac_address": self.mac_address,
            "hostname": self.hostname,
            "open_ports": self.open_ports or [],
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None
        }

class ReportMeta(Base):
    """Metadata logs for PDF/CSV reports"""
    __tablename__ = 'reports'
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    report_name = Column(String(150), nullable=False)
    report_type = Column(String(10), nullable=False)
    file_path = Column(String(255), nullable=False)
    summary_data = Column(JSON, nullable=True)

    def to_dict(self):
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "report_name": self.report_name,
            "report_type": self.report_type,
            "file_path": self.file_path,
            "summary_data": self.summary_data
        }
