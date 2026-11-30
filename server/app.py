
import re
import uuid
import sqlite3
import secrets
import hashlib
import hmac
import sys

from pathlib import Path
from datetime import datetime, timezone
from contextlib import contextmanager

from fastapi import FastAPI, HTTPException, Depends, UploadFile, File, Header
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field


# ============================================================
# CONFIGURATION
# ============================================================

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
UPLOAD_DIR = DATA_DIR / "encrypted_files"
DATABASE = DATA_DIR / "securevault.db"

UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

CLIENT_CANDIDATES = [
    BASE_DIR.parent / "client" / "index.html",
    BASE_DIR / "client" / "index.html",
    BASE_DIR / "static" / "index.html",
]

HOST = "127.0.0.1"
PORT = 8000
BASE_URL = f"http://{HOST}:{PORT}"

MAX_FILE_SIZE = 500 * 1024 * 1024
PASSWORD_ITERATIONS = 310000
SESSION_MAX_AGE_DAYS = 7

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")


app = FastAPI(
    title="SecureVault",
    description="Encrypted file storage, sharing and messaging server.",
    version="2.1",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ============================================================
# DATABASE
# ============================================================

@contextmanager
def db_connection():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def initialize_database():
    with db_connection() as db:

        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS files (
                id TEXT PRIMARY KEY,
                owner TEXT NOT NULL,
                original_filename TEXT NOT NULL,
                stored_filename TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS file_shares (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_id TEXT NOT NULL,
                recipient TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(file_id, recipient)
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender TEXT NOT NULL,
                recipient TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_messages_sender
            ON messages(sender)
        """)

        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_messages_recipient
            ON messages(recipient)
        """)

        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_files_owner
            ON files(owner)
        """)

        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_shares_recipient
            ON file_shares(recipient)
        """)


def purge_old_sessions():
    cutoff = (
        datetime.now(timezone.utc).timestamp()
        - SESSION_MAX_AGE_DAYS * 86400
    )

    with db_connection() as db:
        rows = db.execute(
            "SELECT token, created_at FROM sessions"
        ).fetchall()

        for row in rows:
            try:
                stamp = datetime.fromisoformat(
                    row["created_at"]
                ).timestamp()
            except Exception:
                stamp = 0

            if stamp < cutoff:
                db.execute(
                    "DELETE FROM sessions WHERE token = ?",
                    (row["token"],)
                )


# ============================================================
# PASSWORD AND SESSION HELPERS
# ============================================================

def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_hex(16)

    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt),
        PASSWORD_ITERATIONS
    ).hex()

    return salt, digest


def verify_password(password, salt, expected_hash):
    _, computed = hash_password(password, salt)
    return hmac.compare_digest(computed, expected_hash)


def create_session(username):
    token = secrets.token_urlsafe(48)

    with db_connection() as db:
        db.execute(
            """
            INSERT INTO sessions(token, username, created_at)
            VALUES (?, ?, ?)
            """,
            (token, username, now_iso())
        )

    return token


def user_exists(username):
    with db_connection() as db:
        row = db.execute(
            "SELECT 1 FROM users WHERE username = ?",
            (username,)
        ).fetchone()

    return row is not None


# ============================================================
# AUTHENTICATION
# ============================================================

def current_user(authorization: str = Header(default="")):

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Missing Authorization header."
        )

    parts = authorization.strip().split()

    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(
            status_code=401,
            detail="Malformed Authorization header."
        )

    token = parts[1]

    with db_connection() as db:
        row = db.execute(
            "SELECT username FROM sessions WHERE token = ?",
            (token,)
        ).fetchone()

    if row is None:
        raise HTTPException(
            status_code=401,
            detail="Session invalid or expired. Please log in again."
        )

    return row["username"]


# ============================================================
# REQUEST MODELS
# ============================================================

class Credentials(BaseModel):
    username: str = Field(min_length=1, max_length=32)
    password: str = Field(min_length=1, max_length=256)


class ShareRequest(BaseModel):
    recipient: str = Field(min_length=1, max_length=32)


class MessageRequest(BaseModel):
    recipient: str = Field(min_length=1, max_length=32)
    message: str = Field(min_length=1, max_length=200000)


# ============================================================
# REGISTER
# ============================================================

@app.post("/api/register")
def register(payload: Credentials):

    username = payload.username.strip()
    password = payload.password

    if not USERNAME_PATTERN.fullmatch(username):
        raise HTTPException(
            status_code=400,
            detail="Username must contain 1-32 letters, digits, dots, dashes or underscores."
        )

    if len(password) < 8:
        raise HTTPException(
            status_code=400,
            detail="Password must be at least 8 characters."
        )

    if user_exists(username):
        raise HTTPException(
            status_code=400,
            detail="That username is already taken."
        )

    salt, password_hash = hash_password(password)

    with db_connection() as db:
        db.execute(
            """
            INSERT INTO users
            (username, salt, password_hash, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (username, salt, password_hash, now_iso())
        )

    token = create_session(username)

    return {
        "token": token,
        "username": username
    }


# ============================================================
# LOGIN
# ============================================================

@app.post("/api/login")
def login(payload: Credentials):

    username = payload.username.strip()

    with db_connection() as db:
        row = db.execute(
            """
            SELECT username, salt, password_hash
            FROM users WHERE username = ?
            """,
            (username,)
        ).fetchone()

    if row is None or not verify_password(
        payload.password,
        row["salt"],
        row["password_hash"]
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password."
        )

    token = create_session(username)

    return {
        "token": token,
        "username": username
    }


# ============================================================
# LOGOUT
# ============================================================

@app.post("/api/logout")
def logout(authorization: str = Header(default="")):

    parts = authorization.strip().split()

    if len(parts) == 2 and parts[0].lower() == "bearer":
        with db_connection() as db:
            db.execute(
                "DELETE FROM sessions WHERE token = ?",
                (parts[1],)
            )

    return {"status": "logged out"}


# ============================================================
# REGISTERED USERS
# ============================================================

@app.get("/api/users")
def list_users(username: str = Depends(current_user)):

    with db_connection() as db:
        rows = db.execute(
            """
            SELECT username FROM users
            WHERE username != ?
            ORDER BY username COLLATE NOCASE
            """,
            (username,)
        ).fetchall()

    return {
        "users": [
            {"username": row["username"]}
            for row in rows
        ]
    }


# ============================================================
# UPLOAD ENCRYPTED FILE
# ============================================================

@app.post("/api/files")
async def upload_file(
    file: UploadFile = File(...),
    username: str = Depends(current_user)
):

    file_id = uuid.uuid4().hex
    stored_filename = f"{file_id}.svault"
    destination = UPLOAD_DIR / stored_filename

    size = 0

    try:
        with open(destination, "wb") as output:

            while True:
                chunk = await file.read(1024 * 1024)

                if not chunk:
                    break

                size += len(chunk)

                if size > MAX_FILE_SIZE:
                    raise HTTPException(
                        status_code=413,
                        detail="File exceeds the 500 MB limit."
                    )

                output.write(chunk)

    except HTTPException:
        destination.unlink(missing_ok=True)
        raise

    except Exception as exc:
        destination.unlink(missing_ok=True)

        raise HTTPException(
            status_code=500,
            detail=f"Could not store file: {exc}"
        )

    if size == 0:
        destination.unlink(missing_ok=True)

        raise HTTPException(
            status_code=400,
            detail="Uploaded file is empty."
        )

    original_filename = file.filename or "upload.svault"
    created_at = now_iso()

    with db_connection() as db:
        db.execute(
            """
            INSERT INTO files
            (id, owner, original_filename, stored_filename,
             file_size, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                file_id,
                username,
                original_filename,
                stored_filename,
                size,
                created_at
            )
        )

    return {
        "file_id": file_id,
        "original_filename": original_filename,
        "file_size": size,
        "owner": username,
        "created_at": created_at
    }


# ============================================================
# LIST OWN FILES AND SHARED FILES
# ============================================================

@app.get("/api/files")
def list_files(username: str = Depends(current_user)):

    with db_connection() as db:
        rows = db.execute(
            """
            SELECT id, original_filename, file_size, owner, created_at
            FROM files
            WHERE owner = ?
            OR id IN (
                SELECT file_id FROM file_shares
                WHERE recipient = ?
            )
            ORDER BY created_at DESC
            """,
            (username, username)
        ).fetchall()

    return {
        "files": [dict(row) for row in rows]
    }


# ============================================================
# DOWNLOAD ENCRYPTED FILE
# ============================================================

@app.get("/api/files/{file_id}/download")
def download_file(
    file_id: str,
    username: str = Depends(current_user)
):

    with db_connection() as db:

        row = db.execute(
            """
            SELECT id, owner, original_filename, stored_filename
            FROM files WHERE id = ?
            """,
            (file_id,)
        ).fetchone()

        if row is None:
            raise HTTPException(
                status_code=404,
                detail="File not found."
            )

        if row["owner"] != username:

            share = db.execute(
                """
                SELECT 1 FROM file_shares
                WHERE file_id = ? AND recipient = ?
                """,
                (file_id, username)
            ).fetchone()

            if share is None:
                raise HTTPException(
                    status_code=403,
                    detail="You do not have access to this file."
                )

    path = UPLOAD_DIR / row["stored_filename"]

    if not path.is_file():
        raise HTTPException(
            status_code=410,
            detail="The encrypted file is no longer on the server."
        )

    return FileResponse(
        path=str(path),
        media_type="application/octet-stream",
        filename=f"{row['original_filename']}.svault"
    )


# ============================================================
# SHARE FILE
# ============================================================

@app.post("/api/files/{file_id}/share")
def share_file(
    file_id: str,
    payload: ShareRequest,
    username: str = Depends(current_user)
):

    recipient = payload.recipient.strip()

    if recipient == username:
        raise HTTPException(
            status_code=400,
            detail="You cannot share a file with yourself."
        )

    with db_connection() as db:

        row = db.execute(
            "SELECT owner FROM files WHERE id = ?",
            (file_id,)
        ).fetchone()

        if row is None:
            raise HTTPException(
                status_code=404,
                detail="File not found."
            )

        if row["owner"] != username:
            raise HTTPException(
                status_code=403,
                detail="Only the owner can share this file."
            )

        target = db.execute(
            "SELECT 1 FROM users WHERE username = ?",
            (recipient,)
        ).fetchone()

        if target is None:
            raise HTTPException(
                status_code=404,
                detail="Recipient user does not exist."
            )

        db.execute(
            """
            INSERT OR IGNORE INTO file_shares
            (file_id, recipient, created_at)
            VALUES (?, ?, ?)
            """,
            (file_id, recipient, now_iso())
        )

    return {
        "status": "shared",
        "file_id": file_id,
        "recipient": recipient
    }


# ============================================================
# SEND MESSAGE
# ============================================================

@app.post("/api/messages")
def send_message(
    payload: MessageRequest,
    username: str = Depends(current_user)
):

    recipient = payload.recipient.strip()
    body = payload.message.strip()

    if not body:
        raise HTTPException(
            status_code=400,
            detail="Message cannot be empty."
        )

    if recipient == username:
        raise HTTPException(
            status_code=400,
            detail="You cannot send a message to yourself."
        )

    with db_connection() as db:

        target = db.execute(
            "SELECT 1 FROM users WHERE username = ?",
            (recipient,)
        ).fetchone()

        if target is None:
            raise HTTPException(
                status_code=404,
                detail="Recipient user does not exist."
            )

        db.execute(
            """
            INSERT INTO messages
            (sender, recipient, message, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (username, recipient, body, now_iso())
        )

    return {"status": "sent"}


# ============================================================
# INBOX AND SENT MESSAGES
# ============================================================

@app.get("/api/messages")
def list_messages(username: str = Depends(current_user)):

    with db_connection() as db:
        rows = db.execute(
            """
            SELECT id, sender, recipient, message, created_at
            FROM messages
            WHERE sender = ? OR recipient = ?
            ORDER BY created_at DESC
            LIMIT 300
            """,
            (username, username)
        ).fetchall()

    return {
        "messages": [dict(row) for row in rows]
    }


# ============================================================
# HEALTH CHECK
# ============================================================

@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "time": now_iso()
    }


# ============================================================
# FRONTEND FILE
# ============================================================

def serve_client_page():

    for candidate in CLIENT_CANDIDATES:

        if candidate.is_file():
            return FileResponse(
                str(candidate),
                media_type="text/html"
            )

    return HTMLResponse(
        """
        <html>
        <body style="background:#101827;color:white;
                     font-family:Arial;padding:40px">
            <h1>SecureVault Server Running</h1>
            <h2>Frontend Not Found</h2>
            <p>Please put your frontend file here:</p>
            <pre>SecureVault_Online/client/index.html</pre>
        </body>
        </html>
        """,
        status_code=404
    )


# ============================================================
# MAIN WELCOME PAGE
# ============================================================

@app.get("/", response_class=HTMLResponse)
def home():

    return HTMLResponse("""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>SecureVault</title>

        <style>
            body {
                background:#101827;
                color:#e8eef8;
                font-family:Arial,sans-serif;
                display:flex;
                justify-content:center;
                align-items:center;
                min-height:100vh;
                margin:0;
            }

            .box {
                background:#172438;
                border:1px solid #2b3d55;
                padding:40px;
                border-radius:15px;
                text-align:center;
                width:85%;
                max-width:500px;
            }

            h1 { color:#61b5ff; }

            a {
                display:block;
                background:#1976d2;
                color:white;
                text-decoration:none;
                padding:15px;
                border-radius:8px;
                margin:15px 0;
                font-weight:bold;
            }

            a:hover { background:#258ce9; }

            .small { color:#a9b9ce; }
        </style>
    </head>

    <body>
        <div class="box">
            <h1>SECUREVAULT</h1>
            <p>Secure File Encryption and Sharing System</p>

            <a href="/user1" target="_blank">OPEN USER 1</a>
            <a href="/user2" target="_blank">OPEN USER 2</a>

            <p class="small">AES-256-GCM Encrypted File Storage</p>
        </div>
    </body>
    </html>
    """)


# ============================================================
# USER 1 PAGE
# ============================================================

@app.get("/user1")
def user1_page():
    return serve_client_page()


# ============================================================
# USER 2 PAGE
# ============================================================

@app.get("/user2")
def user2_page():
    return serve_client_page()


# ============================================================
# INITIALIZE DATABASE
# ============================================================

initialize_database()
purge_old_sessions()


# ============================================================
# START SERVER
# ============================================================

if __name__ == "__main__":

    import uvicorn

    print("\n")
    print("=" * 60)
    print("             SECUREVAULT SERVER")
    print("=" * 60)

    print("\nSERVER STATUS: STARTING")
    print("\nWELCOME PAGE:")
    print(f"{BASE_URL}/")

    print("\nUSER 1 - SENDER:")
    print(f"{BASE_URL}/user1")

    print("\nUSER 2 - RECEIVER:")
    print(f"{BASE_URL}/user2")

    print("\nAPI DOCUMENTATION:")
    print(f"{BASE_URL}/docs")

    print("\nHEALTH CHECK:")
    print(f"{BASE_URL}/api/health")

    print("\n" + "=" * 60)
    print("Click a link above to open it in your browser.")
    print("Keep this PowerShell window open while using SecureVault.")
    print("Press CTRL+C to stop the server.")
    print("=" * 60 + "\n")

    uvicorn.run(
        app,
        host=HOST,
        port=PORT,
        reload=False
    )
