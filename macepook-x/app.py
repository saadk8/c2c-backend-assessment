from flask import Flask, request, jsonify, g
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.dialects.postgresql import UUID
from datetime import datetime, timedelta
from functools import wraps
from dotenv import load_dotenv
import requests
import hashlib
import hmac
import random
import time
import uuid
import json
import jwt
import os


load_dotenv()

SERVICE_NAME = os.getenv('SERVICE_NAME')
CLOUD_URL = os.getenv('CLOUD_URL')
CLOUD_SECRET = os.getenv('CLOUD_SECRET')

app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {'pool_pre_ping': True}

db = SQLAlchemy(app)

REACTION_TYPES = ['like', 'love', 'haha', 'wow', 'sad', 'angry']


class Post(db.Model):
    __tablename__ = 'posts'
    id = db.Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    author_id = db.Column(UUID(as_uuid=True), nullable=False)
    author_name = db.Column(db.String(100))
    content = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=db.func.current_timestamp())


class Comment(db.Model):
    __tablename__ = 'comments'
    id = db.Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    post_id = db.Column(UUID(as_uuid=True), db.ForeignKey('posts.id', ondelete='CASCADE'), nullable=False)
    user_id = db.Column(UUID(as_uuid=True), nullable=False)
    username = db.Column(db.String(100))
    body = db.Column(db.Text, nullable=False)
    via_platform = db.Column(db.String(50), nullable=True)
    created_at = db.Column(db.DateTime, default=db.func.current_timestamp())


class Like(db.Model):
    __tablename__ = 'likes'
    post_id = db.Column(UUID(as_uuid=True), db.ForeignKey('posts.id', ondelete='CASCADE'), primary_key=True)
    user_id = db.Column(UUID(as_uuid=True), primary_key=True)
    created_at = db.Column(db.DateTime, default=db.func.current_timestamp())


class Reaction(db.Model):
    __tablename__ = 'reactions'
    post_id = db.Column(UUID(as_uuid=True), db.ForeignKey('posts.id', ondelete='CASCADE'), primary_key=True)
    user_id = db.Column(UUID(as_uuid=True), primary_key=True)
    type = db.Column(db.String(20), nullable=False)
    created_at = db.Column(db.DateTime, default=db.func.current_timestamp())


class ProcessedRequest(db.Model):
    __tablename__ = 'processed_requests'
    idempotency_key = db.Column(db.String(100), primary_key=True)
    status_code = db.Column(db.Integer)
    response_json = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=db.func.current_timestamp())


class UsedNonce(db.Model):
    __tablename__ = 'used_nonces'
    nonce = db.Column(db.String(64), primary_key=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


with app.app_context():
    db.create_all()


public_key = None


def get_public_key():
    global public_key
    if public_key is None:
        response = requests.get(CLOUD_URL + '/api/v1/auth/public-key', timeout=10)
        public_key = response.json()['public_key']
    return public_key


def get_user_from_token():
    auth_header = request.headers.get('Authorization', '')
    if not auth_header.startswith('Bearer '):
        return None
    try:
        return jwt.decode(auth_header.split(' ')[1], get_public_key(), algorithms=['RS256'])
    except jwt.PyJWTError as e:
        print("Token error: ", e)
        return None
    except requests.exceptions.RequestException as e:
        print("Could not get public key from Server C: ", e)
        return None


def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        user = get_user_from_token()
        if not user:
            return jsonify({'message': 'Unauthorized, please login through Server C'}), 401
        g.user = user
        return f(*args, **kwargs)
    return decorated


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


def to_uuid(value):
    try:
        return uuid.UUID(str(value))
    except ValueError:
        return None


def post_to_dict(post):
    return {
        'id': str(post.id),
        'author_id': str(post.author_id),
        'author_name': post.author_name,
        'content': post.content,
        'likes': Like.query.filter_by(post_id=post.id).count(),
        'comments': Comment.query.filter_by(post_id=post.id).count(),
        'reactions': {t: Reaction.query.filter_by(post_id=post.id, type=t).count() for t in REACTION_TYPES},
        'created_at': post.created_at.isoformat(),
    }


def comment_to_dict(comment):
    return {
        'id': str(comment.id),
        'post_id': str(comment.post_id),
        'user_id': str(comment.user_id),
        'username': comment.username,
        'body': comment.body,
        'via_platform': comment.via_platform,
        'created_at': comment.created_at.isoformat(),
    }


def list_posts():
    posts = Post.query.order_by(Post.created_at.desc()).limit(50).all()
    return {'platform': SERVICE_NAME, 'data': [post_to_dict(p) for p in posts]}, 200


def add_comment(user, post_id, body, via_platform=None):
    post_id = to_uuid(post_id)
    if not post_id or not db.session.get(Post, post_id):
        return {'message': 'Post not found'}, 404
    if not body:
        return {'message': 'Missing body'}, 400

    comment = Comment(post_id=post_id, user_id=uuid.UUID(user['sub']), username=user['username'],
                      body=body, via_platform=via_platform)
    db.session.add(comment)
    db.session.commit()
    return {'message': f'Comment added on {SERVICE_NAME}', 'data': comment_to_dict(comment)}, 201


def add_like(user, post_id):
    post_id = to_uuid(post_id)
    if not post_id or not db.session.get(Post, post_id):
        return {'message': 'Post not found'}, 404

    user_id = uuid.UUID(user['sub'])
    if db.session.get(Like, (post_id, user_id)):
        return {'message': 'Already liked'}, 200
    db.session.add(Like(post_id=post_id, user_id=user_id))
    db.session.commit()
    return {'message': f'Post liked on {SERVICE_NAME}'}, 201


def remove_like(user, post_id):
    post_id = to_uuid(post_id)
    if not post_id:
        return {'message': 'Post not found'}, 404

    like = db.session.get(Like, (post_id, uuid.UUID(user['sub'])))
    if not like:
        return {'message': 'Like not found'}, 404
    db.session.delete(like)
    db.session.commit()
    return {'message': f'Like removed on {SERVICE_NAME}'}, 200


def set_reaction(user, post_id, reaction_type):
    post_id = to_uuid(post_id)
    if not post_id or not db.session.get(Post, post_id):
        return {'message': 'Post not found'}, 404
    if reaction_type not in REACTION_TYPES:
        return {'message': f'Reaction type must be one of {REACTION_TYPES}'}, 400

    user_id = uuid.UUID(user['sub'])
    reaction = db.session.get(Reaction, (post_id, user_id))
    if reaction:
        reaction.type = reaction_type
    else:
        db.session.add(Reaction(post_id=post_id, user_id=user_id, type=reaction_type))
    db.session.commit()
    return {'message': f'Reaction set to {reaction_type} on {SERVICE_NAME}'}, 200


@app.route('/')
def home():
    return jsonify({'message': f'{SERVICE_NAME} server is running'}), 200


@app.route('/health', methods=['GET'])
def health():
    return jsonify({'status': 'ok', 'service': SERVICE_NAME}), 200


@app.route('/api/v1/auth/register', methods=['POST'])
def register():
    try:
        response = requests.post(CLOUD_URL + '/api/v1/auth/register', json=request.get_json(), timeout=10)
        return response.content, response.status_code, {'Content-Type': 'application/json'}
    except requests.exceptions.RequestException:
        return jsonify({'message': 'Server C is not reachable'}), 502


@app.route('/api/v1/auth/login', methods=['POST'])
def login():
    try:
        response = requests.post(CLOUD_URL + '/api/v1/auth/login', json=request.get_json(), timeout=10)
        return response.content, response.status_code, {'Content-Type': 'application/json'}
    except requests.exceptions.RequestException:
        return jsonify({'message': 'Server C is not reachable'}), 502


@app.route('/api/v1/posts', methods=['GET'])
@token_required
def get_posts():
    result, status = list_posts()
    return jsonify(result), status


@app.route('/api/v1/posts', methods=['POST'])
@token_required
def create_post():
    data = request.get_json() or {}
    content = data.get('content')
    if not content:
        return jsonify({'message': 'Missing content'}), 400

    post = Post(author_id=uuid.UUID(g.user['sub']), author_name=g.user['username'], content=content)
    db.session.add(post)
    db.session.commit()
    return jsonify({'message': 'Post created', 'data': post_to_dict(post)}), 201


@app.route('/api/v1/posts/<post_id>', methods=['GET'])
@token_required
def get_post(post_id):
    post_uuid = to_uuid(post_id)
    post = db.session.get(Post, post_uuid) if post_uuid else None
    if not post:
        return jsonify({'message': 'Post not found'}), 404
    return jsonify({'data': post_to_dict(post)}), 200


@app.route('/api/v1/posts/<post_id>/likes', methods=['POST'])
@token_required
def like_post(post_id):
    result, status = add_like(g.user, post_id)
    return jsonify(result), status


@app.route('/api/v1/posts/<post_id>/likes', methods=['DELETE'])
@token_required
def unlike_post(post_id):
    result, status = remove_like(g.user, post_id)
    return jsonify(result), status


@app.route('/api/v1/posts/<post_id>/comments', methods=['GET'])
@token_required
def get_comments(post_id):
    post_uuid = to_uuid(post_id)
    if not post_uuid:
        return jsonify({'message': 'Post not found'}), 404
    comments = Comment.query.filter_by(post_id=post_uuid).order_by(Comment.created_at).all()
    return jsonify({'data': [comment_to_dict(c) for c in comments]}), 200


@app.route('/api/v1/posts/<post_id>/comments', methods=['POST'])
@token_required
def comment_post(post_id):
    data = request.get_json() or {}
    result, status = add_comment(g.user, post_id, data.get('body'))
    return jsonify(result), status


@app.route('/api/v1/comments/<comment_id>', methods=['DELETE'])
@token_required
def delete_comment(comment_id):
    comment_uuid = to_uuid(comment_id)
    comment = db.session.get(Comment, comment_uuid) if comment_uuid else None
    if not comment:
        return jsonify({'message': 'Comment not found'}), 404
    if str(comment.user_id) != g.user['sub']:
        return jsonify({'message': 'You can only delete your own comments'}), 403
    db.session.delete(comment)
    db.session.commit()
    return jsonify({'message': 'Comment deleted'}), 200


@app.route('/api/v1/posts/<post_id>/reactions', methods=['PUT'])
@token_required
def react_post(post_id):
    data = request.get_json() or {}
    result, status = set_reaction(g.user, post_id, data.get('type'))
    return jsonify(result), status


@app.route('/api/v1/posts/<post_id>/reactions', methods=['DELETE'])
@token_required
def remove_reaction(post_id):
    post_uuid = to_uuid(post_id)
    reaction = db.session.get(Reaction, (post_uuid, uuid.UUID(g.user['sub']))) if post_uuid else None
    if not reaction:
        return jsonify({'message': 'Reaction not found'}), 404
    db.session.delete(reaction)
    db.session.commit()
    return jsonify({'message': 'Reaction removed'}), 200


@app.route('/api/v1/dev/seed', methods=['POST'])
@token_required
def seed():
    contents = [
        f'First post on {SERVICE_NAME}!',
        'Beautiful sunset today',
        'Anyone up for coffee?',
        'Just finished a 10k run',
        'New recipe turned out great',
    ]
    fake_users = [(uuid.uuid4(), name) for name in ['ali', 'sara', 'john', 'maria']]
    me = (uuid.UUID(g.user['sub']), g.user['username'])

    posts = []
    for content in contents:
        author = random.choice(fake_users + [me])
        post = Post(author_id=author[0], author_name=author[1], content=content)
        db.session.add(post)
        posts.append(post)
    db.session.flush()

    for post in posts:
        for user_id, name in random.sample(fake_users, 2):
            db.session.add(Comment(post_id=post.id, user_id=user_id, username=name, body=f'Nice one! ({name})'))
        for user_id, name in random.sample(fake_users, random.randint(1, 4)):
            db.session.add(Like(post_id=post.id, user_id=user_id))
        for user_id, name in random.sample(fake_users, random.randint(1, 3)):
            db.session.add(Reaction(post_id=post.id, user_id=user_id, type=random.choice(REACTION_TYPES)))

    db.session.commit()
    return jsonify({'message': f'Added {len(posts)} mock posts to {SERVICE_NAME}'}), 201


@app.route('/api/v1/remote/actions', methods=['POST'])
@token_required
def remote_action():
    data = request.get_json() or {}
    if not data.get('action'):
        return jsonify({'message': 'Missing action'}), 400

    idempotency_key = request.headers.get('Idempotency-Key') or str(uuid.uuid4())

    try:
        response = signed_post(
            CLOUD_URL, '/internal/v1/relay', CLOUD_SECRET, SERVICE_NAME,
            {'action': data.get('action'), 'payload': data.get('payload') or {}},
            request.headers.get('Authorization'), idempotency_key
        )
    except requests.exceptions.RequestException:
        return jsonify({'message': 'Server C is not reachable'}), 502

    return response.content, response.status_code, {'Content-Type': 'application/json'}


@app.route('/internal/v1/actions', methods=['POST'])
def internal_actions():
    if request.headers.get('X-Service-Id') != 'cloud':
        return jsonify({'message': 'Only Server C can call this'}), 401

    error = check_signature(CLOUD_SECRET)
    if error:
        print("Rejected internal request: ", error)
        return jsonify({'message': error}), 401

    user = get_user_from_token()
    if not user:
        return jsonify({'message': 'Invalid user token'}), 401

    idempotency_key = request.headers.get('Idempotency-Key')
    if idempotency_key:
        done = db.session.get(ProcessedRequest, idempotency_key)
        if done:
            return done.response_json, done.status_code, {'Content-Type': 'application/json'}

    data = request.get_json() or {}
    action = data.get('action')
    payload = data.get('payload') or {}
    source = data.get('source')

    if action == 'post.list':
        result, status = list_posts()
    elif action == 'comment.create':
        result, status = add_comment(user, payload.get('post_id'), payload.get('body'), via_platform=source)
    elif action == 'like.create':
        result, status = add_like(user, payload.get('post_id'))
    elif action == 'like.delete':
        result, status = remove_like(user, payload.get('post_id'))
    elif action == 'reaction.set':
        result, status = set_reaction(user, payload.get('post_id'), payload.get('type'))
    else:
        result, status = {'message': f'Unknown action {action}'}, 400

    if idempotency_key and action != 'post.list':
        db.session.add(ProcessedRequest(idempotency_key=idempotency_key, status_code=status,
                                        response_json=json.dumps(result)))
        db.session.commit()

    return jsonify(result), status


if __name__ == '__main__':
    app.run(port=int(os.getenv('PORT', 5101)), debug=True)
