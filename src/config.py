import os

class Config:
    """System configuration variables"""
    # Database
    DB_USER = os.getenv("DB_USER", "")
    DB_PASSWORD = os.getenv("DB_PASSWORD", "")
    DB_HOST = os.getenv("DB_HOST", "localhost")
    DB_PORT = os.getenv("DB_PORT", "5432")
    DB_NAME = os.getenv("DB_NAME", "packetforge")
    
    # Construction of PostgreSQL URI
    # Default to homebrew style (no auth) if user is not provided
    if DB_USER:
        DATABASE_URL = f"postgresql://{DB_USER}:{DB_PASSWORD}@{DB_HOST}:{DB_PORT}/{DB_NAME}"
    else:
        DATABASE_URL = os.getenv("DATABASE_URL", f"postgresql://localhost/{DB_NAME}")
        
    # JWT Authentication
    JWT_SECRET = os.getenv("JWT_SECRET", "packetforge_super_secret_cyber_key_1337!")
    JWT_EXPIRY_HOURS = int(os.getenv("JWT_EXPIRY_HOURS", "24"))
    
    # Threat Intelligence API Keys (optional - system will mock if missing)
    ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
    OTX_API_KEY = os.getenv("OTX_API_KEY", "")
    VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
    
    # Application Context
    ENV = os.getenv("FLASK_ENV", "development")
    DEBUG = os.getenv("FLASK_DEBUG", "True").lower() == "true"
