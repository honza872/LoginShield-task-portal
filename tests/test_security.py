import sqlite3
from cryptography.fernet import Fernet
from werkzeug.security import check_password_hash
import pytest
from app import create_app

@pytest.fixture
def app(tmp_path):
    application = create_app({'TESTING': True, 'CSRF_ENABLED': False, 'DATABASE': str(tmp_path/'test.sqlite'), 'SECRET_KEY': 'x'*64, 'FERNET_KEY': Fernet.generate_key().decode()})
    application.init_db()
    return application

def login(client,user='ihsan',password='Ihsan123!'):
    return client.post('/login',data={'username':user,'password':password},follow_redirects=True)

@pytest.mark.parametrize('enabled,expected',[(False,200),(True,403)])
def test_rbac_blocks_student_admin_page(app,enabled,expected):
    app.config['RBAC_ENABLED']=enabled
    client=app.test_client(); login(client)
    assert client.get('/admin').status_code==expected

@pytest.mark.parametrize('enabled,has_policy',[(False,False),(True,True)])
def test_csp_toggle(app,enabled,has_policy):
    app.config['CSP_ENABLED']=enabled
    response=app.test_client().get('/')
    assert ('Content-Security-Policy' in response.headers)==has_policy

@pytest.mark.parametrize('enabled,expected',[(False,200),(True,429)])
def test_login_throttle_toggle(app,enabled,expected):
    app.config['LIMIT_ENABLED']=enabled; client=app.test_client()
    for _ in range(5): client.post('/login',data={'username':'ihsan','password':'wrong'})
    response=client.post('/login',data={'username':'ihsan','password':'wrong'})
    assert response.status_code==expected

def test_users_only_see_their_own_tasks(app):
    client=app.test_client(); login(client)
    body=client.get('/dashboard').get_data(as_text=True)
    assert 'Read chapter 4' in body and 'Prepare notes' not in body

def test_login_uses_hashed_password_and_secure_cookie(app):
    client=app.test_client(); response=client.post('/login',data={'username':'ihsan','password':'Ihsan123!'})
    assert 'Ihsan123!' not in str(response.headers)
    assert 'HttpOnly' in response.headers.get('Set-Cookie','')

@pytest.mark.parametrize('enabled,expected', [(False,302),(True,400)])
def test_csrf_blocks_forged_task(app,enabled,expected):
    client=app.test_client(); login(client); app.config['CSRF_ENABLED']=enabled
    response=client.post('/tasks/new',data={'title':'Forged task','category':'Study'})
    assert response.status_code==expected
    assert ('Forged task' in client.get('/dashboard').get_data(as_text=True)) is (not enabled)

def test_throttle_fresh_sessions_and_window(app):
    import sqlite3
    app.config['LIMIT_ENABLED'] = True
    data = {'username': 'ihsan', 'password': 'wrong'}
    for _ in range(5):
        assert app.test_client().post('/login', data=data).status_code == 200
    fresh = app.test_client()
    assert fresh.post('/login', data=data).status_code == 429
    assert fresh.post('/login', data=data, environ_overrides={'REMOTE_ADDR': '192.0.2.1'}).status_code == 200
    with sqlite3.connect(app.config['DATABASE']) as conn:
        conn.execute('UPDATE login_attempts SET attempted_at=0 WHERE ip=?', ('127.0.0.1',))
    assert app.test_client().post('/login', data=data).status_code == 200

def test_stored_hash_and_encrypted_email(app):
    with sqlite3.connect(app.config['DATABASE']) as conn:
        row = conn.execute("SELECT password, email_enc FROM users WHERE username=?", ('ihsan',)).fetchone()
    assert row[0] != 'Ihsan123!'
    assert check_password_hash(row[0], 'Ihsan123!')
    assert row[1] != 'ihsan@example.invalid'
    assert Fernet(app.config['FERNET_KEY'].encode()).decrypt(row[1].encode()) == b'ihsan@example.invalid'

def test_valid_csrf_and_logout(app):
    app.config['CSRF_ENABLED'] = True
    client = app.test_client()
    client.get('/login')
    with client.session_transaction() as sess: token = sess['csrf_token']
    assert client.post('/login', data={'username':'ihsan', 'password':'Ihsan123!', 'csrf_token':token}).status_code == 302
    client.get('/tasks/new')
    with client.session_transaction() as sess: token = sess['csrf_token']
    assert client.post('/tasks/new', data={'title':'Valid task', 'category':'Study', 'csrf_token':token}).status_code == 302
    assert b'Valid task' in client.get('/dashboard').data
    assert client.post('/logout', data={'csrf_token':token}).status_code == 302
    assert client.get('/dashboard').status_code == 302

def test_cross_user_and_own_delete(app):
    client = app.test_client()
    login(client)
    with sqlite3.connect(app.config['DATABASE']) as conn: foreign_id = conn.execute("SELECT id FROM tasks WHERE title=?", ('Prepare notes',)).fetchone()[0]
    with sqlite3.connect(app.config['DATABASE']) as conn: own_id = conn.execute("SELECT id FROM tasks WHERE title=?", ('Read chapter 4',)).fetchone()[0]
    assert client.post(f'/tasks/{foreign_id}/delete').status_code == 302
    with sqlite3.connect(app.config['DATABASE']) as conn: assert conn.execute("SELECT id FROM tasks WHERE id=?", (foreign_id,)).fetchone()
    assert client.post(f'/tasks/{own_id}/delete').status_code == 302
    with sqlite3.connect(app.config['DATABASE']) as conn: assert conn.execute("SELECT id FROM tasks WHERE id=?", (own_id,)).fetchone() is None

@pytest.mark.parametrize('title,category', [('', 'Study'), ('x'*81, 'Study'), ('<script>', 'Study'), ('Okay', 'Other')])
def test_invalid_task_rejected(app, title, category):
    client = app.test_client()
    login(client)
    with sqlite3.connect(app.config['DATABASE']) as conn: before = conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0]
    assert client.post('/tasks/new', data={'title':title, 'category':category}).status_code == 200
    with sqlite3.connect(app.config['DATABASE']) as conn: after = conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0]
    assert after == before

def test_missing_keys_fail_closed():
    with pytest.raises(RuntimeError): create_app({'SECRET_KEY':None, 'FERNET_KEY':Fernet.generate_key().decode()})
    with pytest.raises(RuntimeError): create_app({'SECRET_KEY':'x'*64, 'FERNET_KEY':'invalid'})

def test_https_cookie_and_shared_error_page(app):
    app.config['SESSION_COOKIE_SECURE'] = True
    client = app.test_client()
    response = client.get('/login')
    assert 'Secure' in response.headers.get('Set-Cookie', '')
    method_error = client.get('/logout')
    not_found = client.get('/missing')
    assert method_error.status_code == 405 and not_found.status_code == 404
    assert method_error.data == not_found.data
    assert 'POST' in method_error.headers.get('Allow', '')
def test_logout_without_csrf_token_is_blocked(app):
    client = app.test_client()
    login(client)

    app.config['CSRF_ENABLED'] = True

    response = client.post('/logout')

    assert response.status_code == 400
    assert client.get('/dashboard').status_code == 200
