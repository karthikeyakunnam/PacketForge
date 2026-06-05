import socket
from datetime import datetime, timezone
from src.models import AssetDevice

HOSTNAME_CACHE = {}

def get_hostname(ip: str) -> str:
    """Perform reverse DNS lookup with caching and timeout fallback"""
    if ip in HOSTNAME_CACHE:
        return HOSTNAME_CACHE[ip]
        
    try:
        # Avoid hanging on dns requests by setting socket timeout
        socket.setdefaulttimeout(0.5)
        name, _, _ = socket.gethostbyaddr(ip)
        HOSTNAME_CACHE[ip] = name
        return name
    except Exception:
        # Fallback
        HOSTNAME_CACHE[ip] = f"Host-{ip.replace('.', '-')}"
        return HOSTNAME_CACHE[ip]

def update_asset_inventory(db_session, ip: str, mac: str = None, port: int = None, is_server_response: bool = False):
    """Update or register an asset in database"""
    if not ip or ip == "Unknown" or ip == "Private Network" or ip.startswith("224.") or ip.startswith("255."):
        return
        
    now = datetime.now(timezone.utc)
    asset = db_session.query(AssetDevice).filter(AssetDevice.ip_address == ip).first()
    
    if asset:
        # Update existing
        asset.last_seen = now
        if mac:
            asset.mac_address = mac
            
        # If this is a server responding with SYN-ACK, add to open ports
        if is_server_response and port:
            current_ports = asset.open_ports or []
            if port not in current_ports:
                # Create new list to trigger SQLAlchemy change tracking
                asset.open_ports = list(set(current_ports + [port]))
                
        try:
            db_session.commit()
        except Exception as e:
            db_session.rollback()
            print(f"Error updating asset {ip}: {e}")
    else:
        # Register new
        hostname = get_hostname(ip)
        open_ports = [port] if (is_server_response and port) else []
        
        try:
            new_asset = AssetDevice(
                ip_address=ip,
                mac_address=mac,
                hostname=hostname,
                open_ports=open_ports,
                first_seen=now,
                last_seen=now
            )
            db_session.add(new_asset)
            db_session.commit()
        except Exception as e:
            db_session.rollback()
            print(f"Error creating asset {ip}: {e}")
