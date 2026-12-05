from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from sqlalchemy.dialects.postgresql import UUID
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from datetime import datetime, timedelta
from dotenv import load_dotenv
import requests
import secrets
import hashlib
import hmac
import time
import uuid
import json
import jwt
import os


load_dotenv()

app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {'pool_pre_ping': True}

db = SQLAlchemy(app)

ACCESS_TOKEN_MINUTES = int(os.getenv('ACCESS_TOKEN_MINUTES', 60))
REFRESH_TOKEN_DAYS = 7

SERVICES = {
    'macepook': {'url': os.getenv('MACEPOOK_URL'), 'secret': os.getenv('MACEPOOK_SECRET')},
    'pinstagram': {'url': os.getenv('PINSTAGRAM_URL'), 'secret': os.getenv('PINSTAGRAM_SECRET')},
}

ALLOWED_ACTIONS = {
    'macepook': ['post.list', 'comment.create', 'like.create', 'like.delete', 'reaction.set'],
    'pinstagram': ['post.list', 'comment.create', 'like.create', 'like.delete', 'reaction.set'],
}


KEY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'private.pem')

if os.getenv('JWT_PRIVATE_KEY'):
    PRIVATE_KEY = os.getenv('JWT_PRIVATE_KEY').encode()
else:
    if not os.path.exists(KEY_FILE):
        print("No private key found, creating a new one")
        new_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with open(KEY_FILE, 'wb') as f:
            f.write(new_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()
            ))

    with open(KEY_FILE, 'rb') as f:
        PRIVATE_KEY = f.read()

PUBLIC_KEY = serialization.load_pem_private_key(PRIVATE_KEY, password=None).public_key().public_bytes(
    serialization.Encoding.PEM,
    serialization.PublicFormat.SubjectPublicKeyInfo
).decode()


class User(db.Model):
    __tablename__ = 'users'
    id = db.Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email = db.Column(db.String(255), unique=True, nullable=False)
    username = db.Column(db.String(100), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=db.func.current_timestamp())


class RefreshToken(db.Model):
    __tablename__ = 'refresh_tokens'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(UUID(as_uuid=True), db.ForeignKey('users.id'), nullable=False)
    token_hash = db.Column(db.String(64), unique=True, nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False)
    revoked = db.Column(db.Boolean, default=False)


class AuditLog(db.Model):
    __tablename__ = 'audit_log'
    id = db.Column(db.Integer, primary_key=True)
    source_service = db.Column(db.String(50), nullable=False)
    target_service = db.Column(db.String(50), nullable=False)
    action = db.Column(db.String(50), nullable=False)
    user_id = db.Column(UUID(as_uuid=True), nullable=True)
    idempotency_key = db.Column(db.String(100))
    status = db.Column(db.String(20))
    created_at = db.Column(db.DateTime, default=db.func.current_timestamp())


class UsedNonce(db.Model):
    __tablename__ = 'used_nonces'
    nonce = db.Column(db.String(64), primary_key=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


with app.app_context():
    db.create_all()


def create_access_token(user):
    payload = {
        'sub': str(user.id),
        'email': user.email,
        'username': user.username,
        'iat': datetime.utcnow(),
        'exp': datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_MINUTES),
    }
    return jwt.encode(payload, PRIVATE_KEY, algorithm='RS256')


def create_refresh_token(user):
    token = secrets.token_urlsafe(48)
    db.session.add(RefreshToken(
        user_id=user.id,
        token_hash=hashlib.sha256(token.encode()).hexdigest(),
        expires_at=datetime.utcnow() + timedelta(days=REFRESH_TOKEN_DAYS)
    ))
    db.session.commit()
    return token


def get_user_from_token():
    auth_header = request.headers.get('Authorization', '')
    if not auth_header.startswith('Bearer '):
        return None
    try:
        return jwt.decode(auth_header.split(' ')[1], PUBLIC_KEY, algorithms=['RS256'])
    except jwt.PyJWTError as e:
        print("Token error: ", e)
        return None


def make_signature(secret, method, path, timestamp, nonce, body):
    body_hash = hashlib.sha256(body).hexdigest()
    message = f"{method}\n{path}\n{timestamp}\n{nonce}\n{body_hash}"
    return hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()


def check_signature(secret):
    timestamp = request.headers.get('X-Timestamp')
    nonce = request.headers.get('X-Nonce')
    signature = request.headers.get('X-Signature')

    if not timestamp or not nonce or not signature:
        return 'Missing signature headers'

    try:
        if abs(time.time() - int(timestamp)) > 300:
            return 'Request is too old'
    except ValueError:
        return 'Invalid timestamp'

    expected = make_signature(secret, request.method, request.path, timestamp, nonce, request.get_data())
    if not hmac.compare_digest(expected, signature):
        return 'Invalid signature'

    UsedNonce.query.filter(UsedNonce.created_at < datetime.utcnow() - timedelta(minutes=10)).delete()
    if db.session.get(UsedNonce, nonce):
        db.session.commit()
        return 'Nonce already used'
    db.session.add(UsedNonce(nonce=nonce))
    db.session.commit()
    return None


def signed_post(base_url, path, secret, service_id, data, user_token, idempotency_key):
    body = json.dumps(data).encode()
    for attempt in range(3):
        timestamp = str(int(time.time()))
        nonce = uuid.uuid4().hex
        headers = {
            'Content-Type': 'application/json',
            'X-Service-Id': service_id,
            'X-Timestamp': timestamp,
            'X-Nonce': nonce,
            'X-Signature': make_signature(secret, 'POST', path, timestamp, nonce, body),
            'Idempotency-Key': idempotency_key,
            'Authorization': user_token or '',
        }
        try:
            return requests.post(base_url + path, data=body, headers=headers, timeout=10)
        except requests.exceptions.RequestException as e:
            print(f"Attempt {attempt + 1} to {base_url + path} failed: ", e)
            if attempt == 2:
                raise
            time.sleep(1)


@app.route('/')
def home():
    return jsonify({'message': 'Server C (Cloud) is running'}), 200


@app.route('/health', methods=['GET'])
def health():
    return jsonify({'status': 'ok', 'service': 'cloud'}), 200


@app.route('/api/v1/auth/register', methods=['POST'])
def register():
    data = request.get_json() or {}
    email = data.get('email')
    username = data.get('username')
    password = data.get('password')

    if not email or not username or not password:
        return jsonify({'message': 'Missing email, username or password'}), 400

    if User.query.filter_by(email=email).first() is not None:
        return jsonify({'message': 'Email already registered'}), 400

    if User.query.filter_by(username=username).first() is not None:
        return jsonify({'message': 'Username already taken'}), 400

    new_user = User(email=email, username=username, password_hash=generate_password_hash(password))
    try:
        db.session.add(new_user)
        db.session.commit()
        return jsonify({'message': 'User created successfully', 'data': {
            'user_id': str(new_user.id),
            'email': new_user.email,
            'username': new_user.username,
        }}), 201
    except Exception as e:
        db.session.rollback()
        print(e)
        return jsonify({'message': 'Error creating user'}), 500


@app.route('/api/v1/auth/login', methods=['POST'])
def login():
    data = request.get_json() or {}
    email = data.get('email')
    password = data.get('password')

    if not email or not password:
        return jsonify({'message': 'Missing email or password'}), 400

    user = User.query.filter_by(email=email).first()
    if user and check_password_hash(user.password_hash, password):
        return jsonify({'message': 'Logged in successfully', 'data': {
            'access_token': create_access_token(user),
            'refresh_token': create_refresh_token(user),
            'expires_in_minutes': ACCESS_TOKEN_MINUTES,
            'user_id': str(user.id),
            'username': user.username,
        }}), 200
    else:
        return jsonify({'message': 'Invalid email or password'}), 401


@app.route('/api/v1/auth/refresh', methods=['POST'])
def refresh():
    data = request.get_json() or {}
    token = data.get('refresh_token')
    if not token:
        return jsonify({'message': 'Missing refresh_token'}), 400

    saved = RefreshToken.query.filter_by(token_hash=hashlib.sha256(token.encode()).hexdigest()).first()
    if not saved or saved.revoked or saved.expires_at < datetime.utcnow():
        return jsonify({'message': 'Invalid or expired refresh token'}), 401

    user = db.session.get(User, saved.user_id)
    return jsonify({'data': {'access_token': create_access_token(user), 'expires_in_minutes': ACCESS_TOKEN_MINUTES}}), 200


@app.route('/api/v1/auth/public-key', methods=['GET'])
def public_key():
    return jsonify({'algorithm': 'RS256', 'public_key': PUBLIC_KEY}), 200


@app.route('/api/v1/users/me', methods=['GET'])
def me():
    token_data = get_user_from_token()
    if not token_data:
        return jsonify({'message': 'Unauthorized'}), 401

    user = db.session.get(User, uuid.UUID(token_data['sub']))
    if not user:
        return jsonify({'message': 'User not found'}), 404
    return jsonify({'data': {
        'user_id': str(user.id),
        'email': user.email,
        'username': user.username,
        'created_at': user.created_at.isoformat(),
    }}), 200


@app.route('/api/v1/audit-log', methods=['GET'])
def audit_log():
    token_data = get_user_from_token()
    if not token_data:
        return jsonify({'message': 'Unauthorized'}), 401

    logs = AuditLog.query.filter_by(user_id=uuid.UUID(token_data['sub'])).order_by(AuditLog.id.desc()).limit(50).all()
    return jsonify({'data': [{
        'id': log.id,
        'source': log.source_service,
        'target': log.target_service,
        'action': log.action,
        'status': log.status,
        'idempotency_key': log.idempotency_key,
        'created_at': log.created_at.isoformat(),
    } for log in logs]}), 200


@app.route('/internal/v1/relay', methods=['POST'])
def relay():
    source = request.headers.get('X-Service-Id')
    if source not in SERVICES:
        return jsonify({'message': 'Unknown service'}), 401

    error = check_signature(SERVICES[source]['secret'])
    if error:
        print(f"Rejected relay from {source}: {error}")
        return jsonify({'message': error}), 401

    token_data = get_user_from_token()
    if not token_data:
        return jsonify({'message': 'Invalid user token'}), 401

    data = request.get_json() or {}
    action = data.get('action')
    payload = data.get('payload') or {}
    target = 'pinstagram' if source == 'macepook' else 'macepook'

    if action not in ALLOWED_ACTIONS[source]:
        return jsonify({'message': f'{source} is not allowed to do {action} on {target}'}), 403

    idempotency_key = request.headers.get('Idempotency-Key') or str(uuid.uuid4())
    log = AuditLog(source_service=source, target_service=target, action=action,
                   user_id=uuid.UUID(token_data['sub']), idempotency_key=idempotency_key, status='pending')
    db.session.add(log)
    db.session.commit()

    try:
        response = signed_post(
            SERVICES[target]['url'], '/internal/v1/actions', SERVICES[target]['secret'], 'cloud',
            {'action': action, 'payload': payload, 'source': source},
            request.headers.get('Authorization'), idempotency_key
        )
    except requests.exceptions.RequestException:
        log.status = 'failed'
        db.session.commit()
        return jsonify({'message': f'{target} is not reachable right now'}), 502

    log.status = str(response.status_code)
    db.session.commit()
    return response.content, response.status_code, {'Content-Type': 'application/json'}


if __name__ == '__main__':
    app.run(port=int(os.getenv('PORT', 5100)), debug=True)
