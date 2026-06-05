import sys
import os

# Adjust path to find src package dynamically
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.database import init_db, db_session
from src.models import User

def main():
    print("Testing Database Schema Initialization...")
    try:
        # Initialize schema and seed users
        init_db()
        
        # Verify users exist
        session = db_session()
        users = session.query(User).all()
        print(f"Success! Found {len(users)} registered users:")
        for u in users:
            print(f" - Username: {u.username}, Role: {u.role}")
        
        session.close()
        print("Database schema verification PASSED.")
        sys.exit(0)
    except Exception as e:
        print(f"Error during DB verification: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
