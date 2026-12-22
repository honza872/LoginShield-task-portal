# LoginShield

LoginShield is a local secure-login demonstration with a small personal task portal. It uses invented demo data only. The three demo accounts are `ihsan / Ihsan123!`, `raman / Raman123!`, and `staff / Admin123!`.

## Run

```sh
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python -c "import secrets; print(secrets.token_hex(32))"
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Copy the first output into `SECRET_KEY` and the second into `FERNET_KEY` in `.env`. The app rejects missing or invalid keys. Keep both private and stable; changing the Fernet key makes existing encrypted data unreadable. Run `python app.py` and browse to `http://127.0.0.1:5000`. A fresh database is seeded with the fictional accounts on first startup. Never commit `.env`.
The example uses `SESSION_COOKIE_SECURE=false` for localhost HTTP. For HTTPS, set it to `true`; Secure cookies require HTTPS. This is a teaching demo, not a production deployment. The title allowlist accepts 1-80 ASCII letters, digits, spaces and . , ! ? apostrophe or hyphen; category must be Study, Personal or Project.


Run the required tests with `python -m pytest -q`.

## Routes

`/`, `/login`, `/logout`, `/dashboard`, `/tasks/new`, `/tasks/<id>/delete`, `/admin`.

## Security demos

The three before/after demos use RBAC_ENABLED, CSRF_ENABLED and LIMIT_ENABLED in the test app configuration. Run only the invented local app. These switches are for tests, not deployment.

Run `python -m pytest -v tests/test_security.py` to show the paired False and True cases. The Flask test client sends the same request with each defence off and on: student admin request 200/403; tokenless task POST 302 with task created/400 with task absent; and a sixth bad login POST within 60 seconds 200/429. With the limiter enabled, SQLite stores the first five login POST timestamps per `remote_addr`, including successful attempts. A fresh session from the same address is still limited; a new attempt is allowed when an older timestamp expires. This local demo is not production-grade: shared addresses share a limit, changing IPs can evade it, and proxy configuration and distributed deployment need separate design and monitoring.

CSP and frame headers are extra controls. Their test checks header presence only; it does not demonstrate an attack executing in a browser.
## Troubleshooting

- If Python dependencies are missing, run `python -m pip install -r requirements.txt`.
- If the application cannot start because of missing environment variables, check `.env.example` and configure the required local values.
- If a security test fails, run `python -m pytest -v tests/test_security.py` to identify the failing test.
- Never commit real environment secrets or local database files to GitHub.

