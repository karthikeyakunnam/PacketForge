import sys
import os
import json

# Adjust path dynamically
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from web.app import app
from src.database import db_session
from src.models import User

def main():
    print("Testing REST API Layer & Role-Based Access Control (RBAC)...")
    
    # Enable test mode in Flask
    app.config['TESTING'] = True
    client = app.test_client()
    
    # 1. Access protected route without token (Expect 401)
    print(" - Requesting protected API without token...")
    res = client.get('/api/interfaces')
    assert res.status_code == 401, f"Expected 401, got {res.status_code}"
    print("   [x] Properly blocked unauthorized request.")
    
    # 2. Login as Admin (Expect 200 and token)
    print(" - Logging in as default Admin user (admin/password123)...")
    res = client.post('/api/auth/login', json={
        "username": "admin",
        "password": "password123"
    })
    assert res.status_code == 200, f"Expected 200, got {res.status_code}"
    admin_data = json.loads(res.data)
    admin_token = admin_data['token']
    assert admin_token is not None, "Admin token missing"
    print("   [x] Login successful. JWT received.")
    
    # 3. Access protected route with Admin token (Expect 200)
    print(" - Querying interfaces with Admin token...")
    res = client.get('/api/interfaces', headers={
        "Authorization": f"Bearer {admin_token}"
    })
    print(f"DEBUG: status_code={res.status_code}, data={res.data}")
    assert res.status_code == 200, f"Expected 200, got {res.status_code}"
    print("   [x] Allowed request with valid Admin session.")
    
    # 4. Login as Viewer (Expect 200)
    print(" - Logging in as default Viewer user (viewer/viewer123)...")
    res = client.post('/api/auth/login', json={
        "username": "viewer",
        "password": "viewer123"
    })
    assert res.status_code == 200, f"Expected 200, got {res.status_code}"
    viewer_data = json.loads(res.data)
    viewer_token = viewer_data['token']
    print("   [x] Login successful. JWT received.")

    # 5. Check RBAC: Try to start capture as Viewer (Expect 403 Forbidden)
    print(" - Testing RBAC: Starting sniffing as Viewer...")
    res = client.post('/api/start', json={
        "interface": "lo0",
        "protocol": "tcp"
    }, headers={
        "Authorization": f"Bearer {viewer_token}"
    })
    assert res.status_code == 403, f"Expected 403, got {res.status_code}"
    print("   [x] Properly blocked Viewer role from initiating capture (Forbidden).")

    # 6. Check RBAC: Try to start capture as Admin (Expect 400 or 200, but NOT 403)
    # Since lo0 might not be available on all systems or scapy might fail, we verify that status code is not 403.
    print(" - Testing RBAC: Starting sniffing as Admin...")
    res = client.post('/api/start', json={
        "interface": "lo0",
        "protocol": "tcp"
    }, headers={
        "Authorization": f"Bearer {admin_token}"
    })
    # Admin is authorized, so they should bypass 403. They might get 500 (if interface isn't real/permission denied on host) or 200 (success), or 400, but NOT 403
    assert res.status_code != 403, "Expected Admin to bypass RBAC check, got 403"
    print(f"   [x] Admin successfully bypassed RBAC auth check (Response: {res.status_code}).")

    print("\nAPI Layer & RBAC Verification PASSED.")
    sys.exit(0)

if __name__ == "__main__":
    main()
