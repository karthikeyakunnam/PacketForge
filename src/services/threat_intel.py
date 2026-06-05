import requests
from datetime import datetime, timezone, timedelta
from src.config import Config
from src.models import ThreatIP
from src.services.geoip import get_geoip_info

def check_ip_reputation(db_session, ip: str) -> dict:
    """Check IP reputation against AbuseIPDB/AlienVault OTX and cache in Database"""
    if not ip or ip == "Unknown" or ip == "N/A":
        return {"ip_address": ip, "is_malicious": False}
        
    # Check threats cache table
    cached = db_session.query(ThreatIP).filter(ThreatIP.ip_address == ip).first()
    if cached:
        # If cache is older than 24 hours, update it
        if datetime.now(timezone.utc) - cached.last_checked.replace(tzinfo=timezone.utc) < timedelta(hours=24):
            return cached.to_dict()
            
    is_malicious = False
    abuse_score = 0
    otx_pulses = 0
    vt_positives = 0
    
    # 1. AbuseIPDB
    if Config.ABUSEIPDB_API_KEY:
        try:
            url = 'https://api.abuseipdb.com/api/v2/check'
            headers = {
                'Accept': 'application/json',
                'Key': Config.ABUSEIPDB_API_KEY
            }
            params = {'ipAddress': ip, 'maxAgeInDays': '90'}
            res = requests.get(url, headers=headers, params=params, timeout=3.0)
            if res.status_code == 200:
                data = res.json().get('data', {})
                abuse_score = data.get('abuseConfidenceScore', 0)
                if abuse_score > 50:
                    is_malicious = True
        except Exception as e:
            print(f"AbuseIPDB lookup failed for {ip}: {e}")
            
    # 2. AlienVault OTX
    if Config.OTX_API_KEY:
        try:
            url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"
            headers = {"X-OTX-API-KEY": Config.OTX_API_KEY}
            res = requests.get(url, headers=headers, timeout=3.0)
            if res.status_code == 200:
                data = res.json()
                # count pulses
                otx_pulses = len(data.get("pulse_info", {}).get("pulses", []))
                if otx_pulses > 0:
                    is_malicious = True
        except Exception as e:
            print(f"OTX lookup failed for {ip}: {e}")
            
    # Fallback to mock data if no API keys are provided
    if not Config.ABUSEIPDB_API_KEY and not Config.OTX_API_KEY:
        # Get geo info to determine mock reputation
        geo = get_geoip_info(db_session, ip)
        country = geo.get("country", "")
        
        # Flag Russia (RU) and China (CN) as malicious in our testing framework
        if country in ["Russia", "China"]:
            is_malicious = True
            abuse_score = 85 if country == "Russia" else 75
            otx_pulses = 6 if country == "Russia" else 4
            vt_positives = 18 if country == "Russia" else 12
        elif country == "Germany" and int(ip.split('.')[-1]) % 2 == 0:
            # Add some selective diversity
            is_malicious = True
            abuse_score = 55
            otx_pulses = 2
            vt_positives = 5
            
    # Get ISP and Country details for threats metadata
    geo = get_geoip_info(db_session, ip)
    
    # Save or update cache in threats table
    try:
        if cached:
            cached.is_malicious = is_malicious
            cached.abuse_score = abuse_score
            cached.otx_pulses_count = otx_pulses
            cached.virustotal_positives = vt_positives
            cached.country = geo.get("country")
            cached.isp = geo.get("isp")
            cached.last_checked = func.now() if hasattr(func, 'now') else datetime.now(timezone.utc)
            db_session.commit()
            result = cached.to_dict()
        else:
            new_threat = ThreatIP(
                ip_address=ip,
                is_malicious=is_malicious,
                abuse_score=abuse_score,
                otx_pulses_count=otx_pulses,
                virustotal_positives=vt_positives,
                country=geo.get("country"),
                isp=geo.get("isp")
            )
            db_session.add(new_threat)
            db_session.commit()
            result = new_threat.to_dict()
            
        return result
    except Exception as e:
        db_session.rollback()
        print(f"Error caching threat status for {ip}: {e}")
        return {
            "ip_address": ip,
            "is_malicious": is_malicious,
            "abuse_score": abuse_score,
            "otx_pulses_count": otx_pulses,
            "virustotal_positives": vt_positives,
            "country": geo.get("country"),
            "isp": geo.get("isp")
        }
