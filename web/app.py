#!/usr/bin/env python3
"""
PacketForge - Network Traffic Analysis Platform Flask REST API
Integrated with PostgreSQL, JWT RBAC, Real-time Threat Detection, & SSE Streaming
"""

import sys
import os
from datetime import datetime, timedelta, timezone
import queue
import threading
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from flask import Flask, render_template, jsonify, request, Response, send_from_directory
from flask_cors import CORS
import jwt

# Adjust path to find src package
sys.path.append(os.path.join(os.path.dirname(__file__), '..'))

from src.config import Config
from src.database import init_db, db_session, get_db
from src.models import User, PacketRecord, NetworkFlow, ThreatIP, GeoIPCache, ProtocolTelemetry, ThreatAlert, AssetDevice, ReportMeta
from src.utils.auth import token_required, roles_required, generate_token
from src.packet_sniffer import PacketSniffer, SCAPY_AVAILABLE

if SCAPY_AVAILABLE:
    from scapy.all import get_if_list, get_if_addr
from src.services.pcap_analyzer import analyze_pcap_file
from src.services.reporter import generate_pdf_report, generate_csv_report, generate_json_report

app = Flask(__name__)
app.config['SECRET_KEY'] = Config.JWT_SECRET
app.config['UPLOAD_FOLDER'] = os.path.join(os.path.dirname(__file__), '..', 'uploads')
app.config['REPORTS_FOLDER'] = os.path.join(os.path.dirname(__file__), '..', 'reports')

# Ensure directories exist
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
os.makedirs(app.config['REPORTS_FOLDER'], exist_ok=True)

CORS(app)

# Global sniffer configurations
capture_active = False
sniffer_instance = None
capture_thread = None
capture_lock = threading.Lock()

# SSE Multi-client Pub-Sub System
active_sse_queues = []
sse_lock = threading.Lock()

def sse_broadcast_packet(packet_data):
    """Broadcast captured packet to all connected web dashboard tabs"""
    with sse_lock:
        for q in active_sse_queues:
            try:
                q.put_nowait({"type": "packet", "data": packet_data})
            except queue.Full:
                pass

def sse_broadcast_alert(alert_data):
    """Broadcast security alert to all connected web dashboard tabs"""
    with sse_lock:
        for q in active_sse_queues:
            try:
                q.put_nowait({"type": "alert", "data": alert_data})
            except queue.Full:
                pass

class WebPacketSniffer(PacketSniffer):
    """Web UI execution harness for packet sniffer"""
    def packet_handler(self, packet):
        # Run parent pipeline (GeoIP, Threat DB cache, Asset tracking, SQL logging)
        packet_info = self.parse_packet_scapy(packet)
        if not packet_info:
            return
            
        # Apply CLI/instance protocol filters if set
        if self.filter_protocol and packet_info.protocol.lower() != self.filter_protocol.lower():
            return
            
        # Add to local memory
        self.captured_packets.append(packet_info)
        self.statistics.update(packet_info)
        
        # Broadcast to SSE clients
        sse_broadcast_packet({
            'timestamp': packet_info.timestamp,
            'source_ip': packet_info.source_ip,
            'dest_ip': packet_info.dest_ip,
            'source_port': packet_info.source_port,
            'dest_port': packet_info.dest_port,
            'protocol': packet_info.protocol,
            'length': packet_info.length,
            'info': packet_info.info,
            'country': packet_info.country,
            'asn': packet_info.asn
        })
        
        if self.packet_count > 0 and len(self.captured_packets) >= self.packet_count:
            self.stop_capture()

# --- ROUTES ---

@app.route('/')
def index():
    """Serve Dashboard static HTML"""
    return send_from_directory(os.path.join(app.root_path, 'templates'), 'index.html')

# Fallback route for static files served locally
@app.route('/static/<path:path>')
def serve_static(path):
    return send_from_directory(os.path.join(app.root_path, 'static'), path)

# --- AUTHENTICATION ENDPOINTS ---

@app.route('/api/auth/register', methods=['POST'])
def register():
    """Register User with RBAC role selector"""
    data = request.json or {}
    username = data.get('username')
    password = data.get('password')
    role = data.get('role', 'Viewer')
    
    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400
        
    if role not in ['Admin', 'Analyst', 'Viewer']:
        return jsonify({'error': 'Invalid role choice'}), 400
        
    db = db_session()
    try:
        # Check uniqueness
        exists = db.query(User).filter(User.username == username).first()
        if exists:
            return jsonify({'error': 'Username already registered'}), 400
            
        hashed_password = generate_password_hash(password)
        new_user = User(username=username, password_hash=hashed_password, role=role)
        db.add(new_user)
        db.commit()
        return jsonify({'message': 'Registration successful', 'user': new_user.to_dict()}), 201
    except Exception as e:
        db.rollback()
        return jsonify({'error': str(e)}), 500
    finally:
        db.close()

@app.route('/api/auth/login', methods=['POST'])
def login():
    """JWT User Login"""
    data = request.json or {}
    username = data.get('username')
    password = data.get('password')
    
    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400
        
    db = db_session()
    try:
        user = db.query(User).filter(User.username == username).first()
        if not user or not check_password_hash(user.password_hash, password):
            return jsonify({'error': 'Invalid username or password'}), 401
            
        token = generate_token(user.id, user.username, user.role)
        return jsonify({
            'message': 'Login successful',
            'token': token,
            'user': user.to_dict()
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500
    finally:
        db.close()

@app.route('/api/auth/profile', methods=['GET'])
@token_required
def profile():
    """Get active authenticated session profile info"""
    return jsonify({'user': request.user})

# --- NETWORK INTERFACES ---

@app.route('/api/interfaces', methods=['GET'])
@token_required
def get_interfaces():
    """Get available interfaces list (Any Role)"""
    if not SCAPY_AVAILABLE:
        return jsonify({'error': 'Scapy not available'}), 500
        
    try:
        interfaces = []
        for iface in get_if_list():
            try:
                ip = get_if_addr(iface)
                interfaces.append({'name': iface, 'ip': ip})
            except:
                interfaces.append({'name': iface, 'ip': 'Unknown'})
        return jsonify({'interfaces': interfaces})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# --- CONTROL SNIFFER LAYER ---

@app.route('/api/start', methods=['POST'])
@token_required
@roles_required('Admin', 'Analyst')
def start_capture():
    """Start Background packet capture thread"""
    global capture_active, sniffer_instance, capture_thread
    
    if not SCAPY_AVAILABLE:
        return jsonify({'error': 'Scapy not available'}), 500
        
    with capture_lock:
        if capture_active:
            return jsonify({'error': 'Sniffer capture is already active!'}), 400
            
        data = request.json or {}
        interface = data.get('interface')
        protocol_filter = data.get('protocol')
        packet_count = int(data.get('packet_count', 0))
        
        if not interface:
            return jsonify({'error': 'Interface name is required'}), 400
            
        try:
            sniffer_instance = WebPacketSniffer(
                interface=interface,
                filter_protocol=protocol_filter,
                packet_count=packet_count,
                real_time=False
            )
            sniffer_instance.alert_callback = sse_broadcast_alert
            
            def capture_worker():
                global capture_active
                capture_active = True
                try:
                    sniffer_instance.start_capture()
                finally:
                    capture_active = False
                    
            capture_thread = threading.Thread(target=capture_worker)
            capture_thread.daemon = True
            capture_thread.start()
            
            return jsonify({
                'status': 'started',
                'interface': interface,
                'filter': protocol_filter or 'all'
            })
        except Exception as e:
            return jsonify({'error': str(e)}), 500

@app.route('/api/stop', methods=['POST'])
@token_required
@roles_required('Admin', 'Analyst')
def stop_capture():
    """Halts Background sniffing thread"""
    global capture_active, sniffer_instance
    
    with capture_lock:
        if not capture_active or not sniffer_instance:
            return jsonify({'error': 'No active sniffer thread running.'}), 400
            
        try:
            sniffer_instance.stop_capture()
            capture_active = False
            return jsonify({
                'status': 'stopped',
                'total_packets': len(sniffer_instance.captured_packets)
            })
        except Exception as e:
            return jsonify({'error': str(e)}), 500

@app.route('/api/status', methods=['GET'])
@token_required
def get_status():
    """Check running telemetry status"""
    global capture_active, sniffer_instance
    return jsonify({
        'active': capture_active,
        'total_packets': len(sniffer_instance.captured_packets) if sniffer_instance else 0,
        'statistics': sniffer_instance.statistics.get_summary() if sniffer_instance else {}
    })

# --- SERVER-SENT PACKETS BROADCASTER ---

@app.route('/api/packets/stream')
def stream_packets():
    """SSE Streaming endpoint (Supports auth token via query param)"""
    token = request.args.get('token')
    if not token:
        return jsonify({'error': 'Authorization token required in query'}), 401
        
    try:
        payload = jwt.decode(token, Config.JWT_SECRET, algorithms=['HS256'])
    except jwt.InvalidTokenError:
        return jsonify({'error': 'Invalid token'}), 401
        
    def event_stream():
        q = queue.Queue(maxsize=500)
        with sse_lock:
            active_sse_queues.append(q)
            
        try:
            # Yield initial connection confirmation
            yield f"event: system\ndata: {json.dumps({'status': 'connected'})}\n\n"
            
            while True:
                try:
                    event_data = q.get(timeout=3)
                    event_type = event_data['type']
                    payload_data = event_data['data']
                    yield f"event: {event_type}\ndata: {json.dumps(payload_data)}\n\n"
                except queue.Empty:
                    # Heartbeat
                    yield f"event: heartbeat\ndata: {json.dumps({'keepalive': True})}\n\n"
        finally:
            with sse_lock:
                active_sse_queues.remove(q)
                
    return Response(event_stream(), mimetype='text/event-stream')

# --- DATA QUERY ENDPOINTS ---

@app.route('/api/packets', methods=['GET'])
@token_required
def get_packets():
    """Paginated, Filterable database packet logs"""
    page = int(request.args.get('page', 1))
    per_page = int(request.args.get('per_page', 50))
    search = request.args.get('search', '').strip()
    protocol = request.args.get('protocol', '').strip()
    country = request.args.get('country', '').strip()
    asn = request.args.get('asn', '').strip()
    
    db = db_session()
    try:
        query = db.query(PacketRecord)
        
        # Apply filters
        if protocol:
            query = query.filter(PacketRecord.protocol.ilike(protocol))
        if country:
            query = query.filter(PacketRecord.country.ilike(country))
        if asn:
            query = query.filter(PacketRecord.asn.ilike(asn))
            
        if search:
            query = query.filter(
                (PacketRecord.source_ip.contains(search)) |
                (PacketRecord.dest_ip.contains(search)) |
                (PacketRecord.info.contains(search))
            )
            
        total = query.count()
        packets = query.order_by(PacketRecord.timestamp.desc())\
                       .offset((page - 1) * per_page).limit(per_page).all()
                       
        return jsonify({
            'packets': [p.to_dict() for p in packets],
            'total': total,
            'page': page,
            'per_page': per_page
        })
    finally:
        db.close()

@app.route('/api/threats', methods=['GET'])
@token_required
def get_threat_alerts():
    """Fetch IDS alerts registry"""
    severity = request.args.get('severity', '').strip()
    rule_name = request.args.get('rule_name', '').strip()
    
    db = db_session()
    try:
        query = db.query(ThreatAlert)
        if severity:
            query = query.filter(ThreatAlert.severity.ilike(severity))
        if rule_name:
            query = query.filter(ThreatAlert.rule_name.ilike(rule_name))
            
        alerts = query.order_by(ThreatAlert.timestamp.desc()).limit(100).all()
        return jsonify({'alerts': [a.to_dict() for a in alerts]})
    finally:
        db.close()

@app.route('/api/analytics/talkers', methods=['GET'])
@token_required
def get_top_talkers():
    """Query Top sources, destinations, ports, and protocols by counts/bytes"""
    db = db_session()
    try:
        # Top Sources
        top_sources = db.query(PacketRecord.source_ip, func.count(PacketRecord.id), func.sum(PacketRecord.length))\
                        .group_by(PacketRecord.source_ip)\
                        .order_by(func.count(PacketRecord.id).desc()).limit(10).all()
        # Top Destinations
        top_dests = db.query(PacketRecord.dest_ip, func.count(PacketRecord.id), func.sum(PacketRecord.length))\
                      .group_by(PacketRecord.dest_ip)\
                      .order_by(func.count(PacketRecord.id).desc()).limit(10).all()
        # Top Ports (Union of source & dest ports activity)
        # For simplicity, query active ports in flows
        top_ports = db.query(NetworkFlow.dest_port, func.sum(NetworkFlow.packet_count))\
                      .group_by(NetworkFlow.dest_port)\
                      .order_by(func.sum(NetworkFlow.packet_count).desc()).limit(10).all()
                      
        return jsonify({
            'top_sources': [{'ip': r[0], 'packets': r[1], 'bytes': r[2] or 0} for r in top_sources],
            'top_destinations': [{'ip': r[0], 'packets': r[1], 'bytes': r[2] or 0} for r in top_dests],
            'top_ports': [{'port': r[0], 'packets': int(r[1] or 0)} for r in top_ports]
        })
    finally:
        db.close()

@app.route('/api/analytics/protocols', methods=['GET'])
@token_required
def get_protocol_analytics():
    """Fetch protocol percentages distribution and time trends logs"""
    db = db_session()
    try:
        # Get latest stats telemetry
        latest = db.query(ProtocolTelemetry).order_by(ProtocolTelemetry.timestamp.desc()).first()
        history = db.query(ProtocolTelemetry).order_by(ProtocolTelemetry.timestamp.asc()).limit(50).all()
        
        summary = latest.to_dict() if latest else {
            "tcp_count": 0, "udp_count": 0, "dns_count": 0, "icmp_count": 0,
            "http_count": 0, "https_count": 0, "arp_count": 0, "other_count": 0, "total_packets": 0
        }
        
        return jsonify({
            'summary': summary,
            'history': [h.to_dict() for h in history]
        })
    finally:
        db.close()

@app.route('/api/assets', methods=['GET'])
@token_required
def get_assets():
    """Enumerate Local Asset inventory devices"""
    db = db_session()
    try:
        assets = db.query(AssetDevice).order_by(AssetDevice.last_seen.desc()).all()
        return jsonify({'assets': [a.to_dict() for a in assets]})
    finally:
        db.close()

# --- THREAT HUNTING SEARCH ---

@app.route('/api/hunting/query', methods=['GET'])
@token_required
def threat_hunting():
    """Semantic Threat Hunting engine parsing queries to filters"""
    query_str = request.args.get('query', '').lower().strip()
    if not query_str:
        return jsonify({'packets': [], 'alerts': []})
        
    db = db_session()
    try:
        packets = []
        alerts = []
        
        # 1. Russian / foreign traffic
        if "russia" in query_str or "traffic from russia" in query_str:
            pkt_query = db.query(PacketRecord).filter(PacketRecord.country == "Russia").order_by(PacketRecord.timestamp.desc()).limit(100).all()
            alert_query = db.query(ThreatAlert).filter(ThreatAlert.description.contains("Russia") | ThreatAlert.source_ip.in_(
                db.query(ThreatIP.ip_address).filter(ThreatIP.country == "Russia")
            )).limit(100).all()
            packets = [p.to_dict() for p in pkt_query]
            alerts = [a.to_dict() for a in alert_query]
            
        # 2. ICMP flood
        elif "icmp flood" in query_str or "icmp floods" in query_str:
            alert_query = db.query(ThreatAlert).filter(ThreatAlert.rule_name.ilike("%icmp flood%")).order_by(ThreatAlert.timestamp.desc()).limit(100).all()
            pkt_query = db.query(PacketRecord).filter(PacketRecord.protocol == "ICMP").order_by(PacketRecord.timestamp.desc()).limit(100).all()
            packets = [p.to_dict() for p in pkt_query]
            alerts = [a.to_dict() for a in alert_query]
            
        # 3. DNS Tunneling / exfil
        elif "dns tunneling" in query_str or "dns activity" in query_str or "suspicious dns" in query_str:
            alert_query = db.query(ThreatAlert).filter(ThreatAlert.rule_name.ilike("%dns%")).order_by(ThreatAlert.timestamp.desc()).limit(100).all()
            pkt_query = db.query(PacketRecord).filter(PacketRecord.protocol == "DNS").order_by(PacketRecord.timestamp.desc()).limit(100).all()
            packets = [p.to_dict() for p in pkt_query]
            alerts = [a.to_dict() for a in alert_query]
            
        # 4. Generic string searches
        else:
            pkt_query = db.query(PacketRecord).filter(
                PacketRecord.source_ip.contains(query_str) | 
                PacketRecord.dest_ip.contains(query_str) | 
                PacketRecord.info.contains(query_str)
            ).order_by(PacketRecord.timestamp.desc()).limit(50).all()
            
            alert_query = db.query(ThreatAlert).filter(
                ThreatAlert.source_ip.contains(query_str) | 
                ThreatAlert.rule_name.contains(query_str) | 
                ThreatAlert.description.contains(query_str)
            ).order_by(ThreatAlert.timestamp.desc()).limit(50).all()
            
            packets = [p.to_dict() for p in pkt_query]
            alerts = [a.to_dict() for a in alert_query]
            
        return jsonify({'packets': packets, 'alerts': alerts})
    finally:
        db.close()

# --- PCAP UPLOAD ---

@app.route('/api/pcap/upload', methods=['POST'])
@token_required
@roles_required('Admin', 'Analyst')
def upload_pcap():
    """Upload Wireshark pcap files for background analysis"""
    if 'file' not in request.files:
        return jsonify({'error': 'No file part in upload'}), 400
        
    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'No file selected'}), 400
        
    filename = secure_filename(file.filename)
    if not (filename.endswith('.pcap') or filename.endswith('.pcapng')):
        return jsonify({'error': 'Only .pcap and .pcapng files are supported!'}), 400
        
    filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
    file.save(filepath)
    
    # Process file
    try:
        summary = analyze_pcap_file(filepath)
        return jsonify({
            'message': 'File analyzed successfully',
            'summary': summary
        })
    except Exception as e:
        return jsonify({'error': f"Failed to analyze PCAP: {str(e)}"}), 500

# --- REPORTS ENGINE ---

@app.route('/api/reports/generate', methods=['GET'])
@token_required
def generate_report():
    """Generates document summary report (Admin/Analyst/Viewer)"""
    format_type = request.args.get('format', 'json').lower()
    days = int(request.args.get('days', 1))
    
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=days)
    
    db = db_session()
    try:
        if format_type == 'json':
            json_data = generate_json_report(db, start_time, end_time)
            filename = f"packetforge_report_{int(end_time.timestamp())}.json"
            file_path = os.path.join(app.config['REPORTS_FOLDER'], filename)
            with open(file_path, 'w') as f:
                f.write(json_data)
                
            # Log ReportMeta in db
            report_meta = ReportMeta(
                report_name=f"Traffic Summary JSON ({days}d)",
                report_type="JSON",
                file_path=file_path
            )
            db.add(report_meta)
            db.commit()
            
            return send_from_directory(app.config['REPORTS_FOLDER'], filename, as_attachment=True)
            
        elif format_type == 'csv':
            csv_data = generate_csv_report(db, start_time, end_time)
            filename = f"packetforge_report_{int(end_time.timestamp())}.csv"
            file_path = os.path.join(app.config['REPORTS_FOLDER'], filename)
            with open(file_path, 'w') as f:
                f.write(csv_data)
                
            # Log ReportMeta in db
            report_meta = ReportMeta(
                report_name=f"Traffic Flow CSV ({days}d)",
                report_type="CSV",
                file_path=file_path
            )
            db.add(report_meta)
            db.commit()
            
            return send_from_directory(app.config['REPORTS_FOLDER'], filename, as_attachment=True)
            
        elif format_type == 'pdf':
            pdf_path = generate_pdf_report(db, start_time, end_time, app.config['REPORTS_FOLDER'])
            filename = os.path.basename(pdf_path)
            
            # Log ReportMeta in db
            report_meta = ReportMeta(
                report_name=f"Traffic Summary Report ({days}d)",
                report_type="PDF",
                file_path=pdf_path
            )
            db.add(report_meta)
            db.commit()
            
            return send_from_directory(app.config['REPORTS_FOLDER'], filename, as_attachment=True)
            
        else:
            return jsonify({'error': 'Unsupported format selection'}), 400
    except Exception as e:
        db.rollback()
        return jsonify({'error': f"Error generating report: {str(e)}"}), 500
    finally:
        db.close()

@app.route('/api/reports', methods=['GET'])
@token_required
def get_reports_list():
    """List compiled reports"""
    db = db_session()
    try:
        reports = db.query(ReportMeta).order_by(ReportMeta.timestamp.desc()).all()
        return jsonify({'reports': [r.to_dict() for r in reports]})
    finally:
        db.close()

@app.route('/api/reports/download/<int:report_id>', methods=['GET'])
def download_report(report_id):
    """Download archived report file (Token via query parameter)"""
    token = request.args.get('token')
    if not token:
        return jsonify({'error': 'Token required in query parameter'}), 401
    try:
        payload = jwt.decode(token, Config.JWT_SECRET, algorithms=['HS256'])
    except jwt.InvalidTokenError:
        return jsonify({'error': 'Invalid token'}), 401
        
    db = db_session()
    try:
        report = db.query(ReportMeta).filter(ReportMeta.id == report_id).first()
        if not report:
            return jsonify({'error': 'Report file not found'}), 404
        
        directory = os.path.dirname(report.file_path)
        filename = os.path.basename(report.file_path)
        return send_from_directory(directory, filename, as_attachment=True)
    except Exception as e:
        return jsonify({'error': str(e)}), 500
    finally:
        db.close()

# --- HEALTH CHECKS ---

@app.route('/api/health', methods=['GET'])
def health_check():
    """Platform health check"""
    return jsonify({
        'status': 'healthy',
        'database': 'connected' if db_session else 'disconnected',
        'scapy_available': SCAPY_AVAILABLE,
        'timestamp': datetime.now(timezone.utc).isoformat()
    })

# --- BOOTSTRAP INIT ---

if __name__ == '__main__':
    print("Initializing Database schema...")
    init_db()
    
    print("Access the interface at: http://localhost:5001")
    app.run(host='0.0.0.0', port=5001, debug=False, threaded=True)