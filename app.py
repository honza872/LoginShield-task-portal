from werkzeug.exceptions import HTTPException
import re
import os
import hmac
import secrets
import sqlite3
import logging
import time
from functools import wraps
from datetime import timedelta

from cryptography.fernet import Fernet
from dotenv import load_dotenv
from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

load_dotenv()
logging.basicConfig(level=logging.INFO, format='%(levelname)s %(message)s')
log = logging.getLogger('loginshield')

def create_app(test_config=None):
    app = Flask(__name__)
    app.config.update(SECRET_KEY=os.getenv('SECRET_KEY'),
                      FERNET_KEY=os.getenv('FERNET_KEY'),
                      DATABASE=os.getenv('DATABASE', 'campusboard.sqlite'), DEBUG=False,
                      SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax', SESSION_COOKIE_SECURE=os.getenv('SESSION_COOKIE_SECURE', 'false').lower() == 'true',
                      PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
                      RBAC_ENABLED=True# for RBAC
                      , CSP_ENABLED=True,#prevent XSS atack code is allowed
                      LIMIT_ENABLED=True, #limmets the atemp

                      TESTING=False)
    if test_config: app.config.update(test_config)
    if not isinstance(app.config['SECRET_KEY'], str) or len(app.config['SECRET_KEY']) < 32 or app.config['SECRET_KEY'] == 'replace-with-a-long-random-secret':
        raise RuntimeError('Set a long random SECRET_KEY in .env')
    try:
        Fernet(app.config['FERNET_KEY'].encode())
    except (AttributeError, TypeError, ValueError):
        raise RuntimeError('Set a valid FERNET_KEY in .env') from None

    def db():
        if 'db' not in g:
            g.db = sqlite3.connect(app.config['DATABASE'])
            g.db.row_factory = sqlite3.Row
        return g.db
    @app.teardown_appcontext
    def close_db(_):
        conn = g.pop('db', None)
        if conn: conn.close()

    def init_db():
        conn = sqlite3.connect(app.config['DATABASE'])
        conn.executescript('''CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT, email_enc TEXT);
        CREATE TABLE IF NOT EXISTS tasks(id INTEGER PRIMARY KEY, user_id INTEGER, title TEXT, category TEXT);''')
        conn.execute('CREATE TABLE IF NOT EXISTS login_attempts (ip TEXT NOT NULL, attempted_at REAL NOT NULL)')
        if conn.execute('SELECT COUNT(*) FROM users').fetchone()[0] == 0:
            box = Fernet(app.config['FERNET_KEY'].encode())
            users = [('raman', 'Raman123!', 'student', 'raman@example.invalid'), ('ihsan', 'Ihsan123!', 'student', 'ihsan@example.invalid'), ('staff', 'Admin123!', 'admin', 'staff@example.invalid')]
            for name,pw,role,email in users:
                conn.execute('INSERT INTO users(username,password,role,email_enc) VALUES(?,?,?,?)',
                    (name,generate_password_hash(pw),role,box.encrypt(email.encode()).decode()))
            conn.execute('INSERT INTO tasks(user_id,title,category) VALUES(2,?,?)',('Read chapter 4','Study'))
            conn.execute('INSERT INTO tasks(user_id,title,category) VALUES(1,?,?)',('Prepare notes','Study'))
        conn.commit(); conn.close()
    app.init_db = init_db

    @app.before_request
    def load_user():
        g.user = None
        if session.get('uid'):
            g.user = db().execute('SELECT id,username,role FROM users WHERE id=?',(session['uid'],)).fetchone()
    @app.after_request
    def headers(response):
        if app.config['CSP_ENABLED']:
            response.headers['Content-Security-Policy'] = "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
            response.headers['X-Frame-Options'] = 'DENY'
            response.headers['X-Content-Type-Options'] = 'nosniff'
            response.headers['Referrer-Policy'] = 'same-origin'
        return response
    def login_required(fn):
        @wraps(fn)
        def wrapped(*a,**kw):
            if not g.user: return redirect(url_for('login'))
            return fn(*a,**kw)
        return wrapped
    @app.context_processor
    def csrf_context():
        if 'csrf_token' not in session: session['csrf_token'] = secrets.token_urlsafe(32)
        return {'csrf_token': session['csrf_token']}
    @app.before_request
    def csrf_check():
        if request.method == 'POST' and app.config.get('CSRF_ENABLED', True) and (not session.get('csrf_token') or not hmac.compare_digest(session.get('csrf_token', ''), request.form.get('csrf_token', ''))): abort(400)

    @app.route('/')
    def index(): return render_template('index.html')
    @app.route('/login', methods=['GET','POST'])
    def login():
        if request.method == 'POST':
            username=request.form.get('username','')
            ip=request.remote_addr or 'local'
            if app.config['LIMIT_ENABLED']:
                now = time.time()
                conn = db()
                conn.execute('BEGIN IMMEDIATE')
                conn.execute('DELETE FROM login_attempts WHERE attempted_at <= ?', (now - 60,))
                count = conn.execute('SELECT COUNT(*) FROM login_attempts WHERE ip=?', (ip,)).fetchone()[0]
                if count >= 5:
                    conn.commit()
                    log.info('login throttled ip=%s', ip)
                    abort(429)
                conn.execute('INSERT INTO login_attempts(ip, attempted_at) VALUES (?, ?)', (ip, now))
                conn.commit()
            row=db().execute('SELECT * FROM users WHERE username=?',(username,)).fetchone()
            if row and check_password_hash(row['password'],request.form.get('password','')):
                session.clear(); session.permanent=True; session['uid']=row['id']
                return redirect(url_for('dashboard'))
            log.info('login failed ip=%s',ip); flash('Login failed.')
        return render_template('login.html')
    @app.route('/logout',methods=['POST'])
    def logout(): session.clear(); return redirect(url_for('index'))
    @app.route('/dashboard')
    @login_required
    def dashboard():
        rows=db().execute('SELECT id,title,category FROM tasks WHERE user_id=? ORDER BY id',(g.user['id'],)).fetchall()
        return render_template('dashboard.html',tasks=rows)
    @app.route('/tasks/new',methods=['GET','POST'])
    @login_required
    def new_task():
        if request.method=='POST':
            title=request.form.get('title','').strip(); category=request.form.get('category','')
            if not re.fullmatch(r"[A-Za-z0-9 .,!?'-]{1,80}", title) or category not in ('Study','Personal','Project'):
                flash('Use 1-80 letters, digits, spaces or basic punctuation and a listed category.')
            else:
                db().execute('INSERT INTO tasks(user_id,title,category) VALUES(?,?,?)',(g.user['id'],title,category)); db().commit()
                return redirect(url_for('dashboard'))
        return render_template('new_task.html')
    @app.route('/tasks/<int:task_id>/delete',methods=['POST'])
    @login_required
    def delete_task(task_id):
        db().execute('DELETE FROM tasks WHERE id=? AND user_id=?',(task_id,g.user['id'])); db().commit()
        return redirect(url_for('dashboard'))
    @app.route('/admin')
    @login_required
    def admin():
        if app.config['RBAC_ENABLED'] and g.user['role']!='admin': abort(403)
        users=db().execute('SELECT username,role FROM users ORDER BY username').fetchall()
        return render_template('admin.html',users=users)
    @app.errorhandler(HTTPException)
    def error(err):
        response = err.get_response()
        response.set_data(render_template('error.html'))
        response.content_type = 'text/html; charset=utf-8'
        return response
    return app

if __name__=='__main__':
    app=create_app()
    app.init_db()
    app.run(host=os.getenv('HOST', '127.0.0.1'), port=int(os.getenv('PORT', '8765')), debug=False)
