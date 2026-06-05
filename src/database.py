import sys
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker, scoped_session
from src.config import Config

Base = declarative_base()

# Configure database engine
db_url = Config.DATABASE_URL
engine = None
SessionLocal = None
db_session = None

try:
    print(f"Connecting to database: {db_url}")
    engine = create_engine(
        db_url,
        pool_size=10,
        max_overflow=20,
        pool_recycle=3600,
        pool_pre_ping=True
    )
    # Test connection
    with engine.connect() as conn:
        pass
    print("PostgreSQL connection established successfully.")
except Exception as e:
    print(f"Warning: PostgreSQL connection failed: {e}", file=sys.stderr)
    print("Falling back to local SQLite database: sqlite:///packetforge.db", file=sys.stderr)
    db_url = "sqlite:///packetforge.db"
    engine = create_engine(
        db_url,
        connect_args={"check_same_thread": False} if "sqlite" in db_url else {}
    )

# Setup session registries
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
db_session = scoped_session(SessionLocal)

def init_db():
    """Create all tables in the database"""
    # Import models here to register them with Base metadata
    from src.models import User, PacketRecord, NetworkFlow, ThreatIP, GeoIPCache, ProtocolTelemetry, ThreatAlert, AssetDevice, ReportMeta
    Base.metadata.create_all(bind=engine)
    print("Database schema verified / initialized successfully.")
    
    # Pre-populate default users if table is empty
    session = db_session()
    try:
        if session.query(User).count() == 0:
            from werkzeug.security import generate_password_hash
            
            # Default Admin
            admin = User(
                username="admin",
                password_hash=generate_password_hash("password123"),
                role="Admin"
            )
            # Default Analyst
            analyst = User(
                username="analyst",
                password_hash=generate_password_hash("analyst123"),
                role="Analyst"
            )
            # Default Viewer
            viewer = User(
                username="viewer",
                password_hash=generate_password_hash("viewer123"),
                role="Viewer"
            )
            session.add_all([admin, analyst, viewer])
            session.commit()
            print("Pre-populated default users: admin/password123, analyst/analyst123, viewer/viewer123.")
    except Exception as e:
        session.rollback()
        print(f"Error seeding default users: {e}", file=sys.stderr)
    finally:
        session.close()

def get_db():
    """Dependency for API routes to get database session"""
    db = db_session()
    try:
        yield db
    finally:
        db.close()
