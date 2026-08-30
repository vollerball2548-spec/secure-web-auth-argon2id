from contextlib import asynccontextmanager
from html import escape

from fastapi import FastAPI, Form
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

from database import create_user, get_user_by_username, init_db
from security import hash_password, verify_password


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(title="Secure Web Authentication with Argon2id", lifespan=lifespan)
app.mount("/static", StaticFiles(directory="static"), name="static")


def page(title: str, content: str) -> str:
    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>{escape(title)}</title>
        <link rel="stylesheet" href="/static/style.css">
    </head>
    <body>
        <main class="card">
            <div class="brand">Cybersecurity Lab</div>
            <h1>{escape(title)}</h1>
            {content}
        </main>
    </body>
    </html>
    """


def message_box(message: str, kind: str = "success") -> str:
    return f'<div class="message {kind}">{escape(message)}</div>'


@app.get("/", response_class=HTMLResponse)
def home():
    return page(
        "Secure Authentication",
        """
        <p class="subtitle">FastAPI + SQLite + Argon2id</p>
        <div class="actions">
            <a class="button" href="/register">Register</a>
            <a class="button secondary" href="/login">Login</a>
        </div>
        """,
    )


@app.get("/register", response_class=HTMLResponse)
def register_form():
    return page(
        "User Registration",
        """
        <p class="subtitle">The password is hashed with Argon2id before it is stored.</p>
        <form method="post" action="/register">
            <label>Username</label>
            <input type="text" name="username" required minlength="3" autocomplete="username">

            <label>Password</label>
            <input type="password" name="password" required minlength="6" autocomplete="new-password">

            <label>Confirm Password</label>
            <input type="password" name="confirm_password" required minlength="6" autocomplete="new-password">

            <button type="submit">Register</button>
        </form>
        <p class="link"><a href="/login">Already have an account? Login</a></p>
        """,
    )


@app.post("/register", response_class=HTMLResponse)
def register(
    username: str = Form(...),
    password: str = Form(...),
    confirm_password: str = Form(...),
):
    username = username.strip()

    if len(username) < 3:
        return page("User Registration", message_box("Username must contain at least 3 characters.", "error") + '<p class="link"><a href="/register">Back to Register</a></p>')

    if password != confirm_password:
        return page("User Registration", message_box("Password and Confirm Password do not match.", "error") + '<p class="link"><a href="/register">Back to Register</a></p>')

    if len(password) < 6:
        return page("User Registration", message_box("Password must contain at least 6 characters.", "error") + '<p class="link"><a href="/register">Back to Register</a></p>')

    # Never store the original password. Store only the Argon2id encoded hash.
    password_hash = hash_password(password)

    if not create_user(username, password_hash):
        return page("User Registration", message_box("This username already exists.", "error") + '<p class="link"><a href="/register">Back to Register</a></p>')

    return page(
        "Registration Successful",
        message_box(f"User '{username}' registered successfully.")
        + '<div class="actions"><a class="button" href="/login">Go to Login</a></div>',
    )


@app.get("/login", response_class=HTMLResponse)
def login_form():
    return page(
        "Login Authentication",
        """
        <p class="subtitle">Your password is verified against the stored Argon2id hash.</p>
        <form method="post" action="/login">
            <label>Username</label>
            <input type="text" name="username" required autocomplete="username">

            <label>Password</label>
            <input type="password" name="password" required autocomplete="current-password">

            <button type="submit">Login</button>
        </form>
        <p class="link"><a href="/register">Create a new account</a></p>
        """,
    )


@app.post("/login", response_class=HTMLResponse)
def login(username: str = Form(...), password: str = Form(...)):
    username = username.strip()
    user = get_user_by_username(username)

    if user is None or not verify_password(password, user["password_hash"]):
        return page(
            "Login Failed",
            message_box("Invalid username or password.", "error")
            + '<div class="actions"><a class="button secondary" href="/login">Try Again</a></div>',
        )

    return page(
        "Login Successful",
        message_box(f"Welcome, {username}. Password verification is correct.")
        + '<div class="actions"><a class="button secondary" href="/">Home</a></div>',
    )
