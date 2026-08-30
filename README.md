# Secure Web Authentication with Argon2id

Cybersecurity Lab Part 2: User Registration, Secure Password Storage, and Login Authentication using FastAPI, SQLite, and Argon2id.

## Run

```bash
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

Open `/register` to create an account and `/login` to test authentication.

The SQLite database stores only `username` and `password_hash`; the original plaintext password is never stored.
