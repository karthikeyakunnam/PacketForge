import jwt
from datetime import datetime, timedelta, timezone
from functools import wraps
from flask import request, jsonify
from src.config import Config

# Role mapping for authorization checks
ROLE_HIERARCHY = {
    "Admin": 3,
    "Analyst": 2,
    "Viewer": 1
}

def generate_token(user_id, username, role) -> str:
    """Generate JWT Token for User"""
    payload = {
        'sub': str(user_id),
        'username': username,
        'role': role,
        'exp': datetime.now(timezone.utc) + timedelta(hours=Config.JWT_EXPIRY_HOURS),
        'iat': datetime.now(timezone.utc)
    }
    return jwt.encode(payload, Config.JWT_SECRET, algorithm='HS256')

def token_required(f):
    """Decorator to require valid JWT token for routing"""
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        
        # Check authorization header
        if 'Authorization' in request.headers:
            auth_header = request.headers['Authorization']
            try:
                # Expecting 'Bearer <token>'
                token = auth_header.split(" ")[1]
            except IndexError:
                return jsonify({'error': 'Invalid Token header format. Use "Bearer <token>"'}), 401
        
        if not token:
            return jsonify({'error': 'Authorization token is missing!'}), 401
            
        try:
            payload = jwt.decode(token, Config.JWT_SECRET, algorithms=['HS256'])
            # Attach payload to request
            request.user = {
                'id': payload['sub'],
                'username': payload['username'],
                'role': payload['role']
            }
        except jwt.ExpiredSignatureError:
            return jsonify({'error': 'Token has expired!'}), 401
        except jwt.InvalidTokenError:
            return jsonify({'error': 'Invalid token!'}), 401
            
        return f(*args, **kwargs)
    return decorated

def roles_required(*allowed_roles):
    """Decorator to require specific RBAC roles"""
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if not hasattr(request, 'user'):
                return jsonify({'error': 'Authentication required!'}), 401
                
            user_role = request.user.get('role', 'Viewer')
            
            # Check if role is allowed explicitly
            if user_role not in allowed_roles:
                # If User is Admin, they bypass Analyst/Viewer restrictions
                if user_role == "Admin":
                    pass
                # If User is Analyst, they can access Viewer endpoints
                elif user_role == "Analyst" and "Viewer" in allowed_roles:
                    pass
                else:
                    return jsonify({'error': 'Insufficient permissions for this action!'}), 403
                    
            return f(*args, **kwargs)
        return decorated
    return decorator
