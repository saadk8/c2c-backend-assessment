import requests
import hashlib
import hmac
import json
import time
import uuid
import sys
import os

if len(sys.argv) > 1 and sys.argv[1] == 'vercel':
    C = 'https://c2c-cloud-c.vercel.app'
    X = 'https://c2c-macepook-x.vercel.app'
    Y = 'https://c2c-pinstagram-y.vercel.app'
    SECRET = os.getenv('MACEPOOK_SECRET')
else:
    C = 'http://127.0.0.1:5100'
    X = 'http://127.0.0.1:5101'
    Y = 'http://127.0.0.1:5102'
    SECRET = None
    env_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'macepook-x', '.env')
    if os.path.exists(env_file):
        for line in open(env_file):
            if line.startswith('CLOUD_SECRET='):
                SECRET = line.strip().split('=', 1)[1]

passed = 0
failed = 0


def check(name, condition, details=''):
    global passed, failed
    if condition:
        passed += 1
        print('PASS', name)
    else:
        failed += 1
        print('FAIL', name, '->', str(details)[:300])


def sign(secret, path, body, timestamp=None):
    timestamp = timestamp or str(int(time.time()))
    nonce = uuid.uuid4().hex
    message = f"POST\n{path}\n{timestamp}\n{nonce}\n{hashlib.sha256(body).hexdigest()}"
    return timestamp, nonce, hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()


print(f'Testing C={C}  X={X}  Y={Y}\n')

email = f'test{uuid.uuid4().hex[:6]}@mail.com'
r = requests.post(X + '/api/v1/auth/register', json={'email': email, 'username': email.split('@')[0], 'password': 'pass123'})
check('register through X (forwarded to C)', r.status_code == 201, r.text)
r = requests.post(C + '/api/v1/auth/register', json={'email': email, 'username': 'other', 'password': 'pass123'})
check('duplicate email rejected', r.status_code == 400, r.text)
r = requests.post(C + '/api/v1/auth/login', json={'email': email, 'password': 'wrong'})
check('wrong password -> 401', r.status_code == 401, r.text)
r = requests.post(C + '/api/v1/auth/login', json={'email': email, 'password': 'pass123'})
check('login at C', r.status_code == 200, r.text)
token = r.json()['data']['access_token']
refresh_token = r.json()['data']['refresh_token']
H = {'Authorization': 'Bearer ' + token}

check('users/me', requests.get(C + '/api/v1/users/me', headers=H).status_code == 200)
r = requests.post(C + '/api/v1/auth/refresh', json={'refresh_token': refresh_token})
check('refresh token gives new access token', r.status_code == 200 and 'access_token' in r.json()['data'], r.text)
check('no token -> 401 on X', requests.get(X + '/api/v1/posts').status_code == 401)
check('fake token -> 401 on Y', requests.get(Y + '/api/v1/posts', headers={'Authorization': 'Bearer abc'}).status_code == 401)

check('seed mock data on X', requests.post(X + '/api/v1/dev/seed', headers=H).status_code == 201)
check('seed mock data on Y', requests.post(Y + '/api/v1/dev/seed', headers=H).status_code == 201)
r = requests.post(Y + '/api/v1/posts', headers=H, json={'content': 'my pinstagram post'})
check('create post on Y', r.status_code == 201, r.text)
y_post = r.json()['data']['id']
r = requests.post(X + '/api/v1/posts', headers=H, json={'content': 'my macepook post'})
check('create post on X', r.status_code == 201, r.text)
x_post = r.json()['data']['id']

r = requests.post(X + '/api/v1/remote/actions', headers=H, json={'action': 'post.list'})
check('X lists Pinstagram posts through C', r.status_code == 200 and r.json().get('platform') == 'pinstagram', r.text)

key = str(uuid.uuid4())
body = {'action': 'comment.create', 'payload': {'post_id': y_post, 'body': 'hello from macepook'}}
r1 = requests.post(X + '/api/v1/remote/actions', headers={**H, 'Idempotency-Key': key}, json=body)
check('X comments on a Pinstagram post through C', r1.status_code == 201, r1.text)
r2 = requests.post(X + '/api/v1/remote/actions', headers={**H, 'Idempotency-Key': key}, json=body)
check('retry with same Idempotency-Key returns same answer', r2.status_code == 201 and r2.json() == r1.json(), r2.text)
comments = requests.get(Y + f'/api/v1/posts/{y_post}/comments', headers=H).json()['data']
check('only ONE comment saved in DB Y, marked via macepook',
      len(comments) == 1 and comments[0]['via_platform'] == 'macepook', comments)

r = requests.post(X + '/api/v1/remote/actions', headers=H, json={'action': 'like.create', 'payload': {'post_id': y_post}})
check('X likes a Pinstagram post', r.status_code == 201, r.text)
r = requests.post(X + '/api/v1/remote/actions', headers=H, json={'action': 'reaction.set', 'payload': {'post_id': y_post, 'type': 'love'}})
check('X reacts on a Pinstagram post', r.status_code == 200, r.text)
post = requests.get(Y + f'/api/v1/posts/{y_post}', headers=H).json()['data']
check('Pinstagram post now has 1 like and 1 love', post['likes'] == 1 and post['reactions']['love'] == 1, post)
r = requests.post(X + '/api/v1/remote/actions', headers=H, json={'action': 'reaction.set', 'payload': {'post_id': y_post, 'type': 'bad'}})
check('bad reaction type -> 400', r.status_code == 400, r.text)
r = requests.post(X + '/api/v1/remote/actions', headers=H, json={'action': 'comment.create', 'payload': {'post_id': str(uuid.uuid4()), 'body': 'x'}})
check('unknown post -> 404', r.status_code == 404, r.text)

r = requests.post(Y + '/api/v1/remote/actions', headers=H, json={'action': 'comment.create', 'payload': {'post_id': x_post, 'body': 'hello from pinstagram'}})
check('Y comments on a Macepook post through C', r.status_code == 201 and r.json()['data']['via_platform'] == 'pinstagram', r.text)

r = requests.post(X + '/api/v1/remote/actions', headers=H, json={'action': 'post.delete_all'})
check('action not on the allowlist -> 403', r.status_code == 403, r.text)

r = requests.post(Y + '/internal/v1/actions', headers={**H, 'X-Service-Id': 'cloud'}, json={'action': 'like.create', 'payload': {'post_id': y_post}})
check('calling Y internal route directly (no signature) -> 401', r.status_code == 401, r.text)

b = json.dumps({'action': 'like.create', 'payload': {'post_id': y_post}}).encode()
ts, nonce, sig = sign('wrong-secret', '/internal/v1/actions', b)
r = requests.post(Y + '/internal/v1/actions', data=b, headers={**H, 'Content-Type': 'application/json', 'X-Service-Id': 'cloud',
                                                              'X-Timestamp': ts, 'X-Nonce': nonce, 'X-Signature': sig})
check('forged signature -> 401', r.status_code == 401, r.text)

if SECRET:
    b = json.dumps({'action': 'post.list'}).encode()
    ts, nonce, sig = sign(SECRET, '/internal/v1/relay', b)
    headers = {**H, 'Content-Type': 'application/json', 'X-Service-Id': 'macepook', 'X-Timestamp': ts, 'X-Nonce': nonce, 'X-Signature': sig}
    r1 = requests.post(C + '/internal/v1/relay', data=b, headers=headers)
    r2 = requests.post(C + '/internal/v1/relay', data=b, headers=headers)
    check('correctly signed request accepted', r1.status_code == 200, r1.text)
    check('same request sent again (replay) -> 401', r2.status_code == 401 and 'Nonce' in r2.text, r2.text)

    ts, nonce, sig = sign(SECRET, '/internal/v1/relay', b, timestamp=str(int(time.time()) - 600))
    r = requests.post(C + '/internal/v1/relay', data=b, headers={**headers, 'X-Timestamp': ts, 'X-Nonce': nonce, 'X-Signature': sig})
    check('10 minute old request -> 401', r.status_code == 401, r.text)

    ts, nonce, sig = sign(SECRET, '/internal/v1/relay', b)
    r = requests.post(C + '/internal/v1/relay', data=b, headers={**headers, 'X-Service-Id': 'pinstagram', 'X-Timestamp': ts, 'X-Nonce': nonce, 'X-Signature': sig})
    check('X pretending to be Pinstagram -> 401', r.status_code == 401, r.text)
else:
    print('SKIP replay / timestamp tests (no secret available)')

r = requests.get(C + '/api/v1/audit-log', headers=H)
check('audit log in C has the relayed actions', r.status_code == 200 and len(r.json()['data']) >= 5, r.text)

print(f'\n{passed} passed, {failed} failed')
sys.exit(1 if failed else 0)
