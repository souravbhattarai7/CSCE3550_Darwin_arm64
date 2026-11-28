import base64
import datetime
import json
import os
import sqlite3
import time
import uuid
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HOST = "127.0.0.1"
PORT = 8080
DB_FILE = "totally_not_my_privateKeys.db"
IV_SIZE = 16
RATE_LIMIT = 10
WINDOW_SEC = 1.0

ph = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2, hash_len=32, salt_len=16)
auth_times: deque[float] = deque()


class KeyVault:
    def __init__(self, env_var: str = "NOT_MY_KEY") -> None:
        secret = os.environ.get(env_var)
        if not secret:
            raise RuntimeError(f"{env_var} is required")
        self.key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"jwks-private-key-vault",
        ).derive(secret.encode("utf-8"))

    def encrypt(self, data: bytes) -> bytes:
        iv = os.urandom(IV_SIZE)
        padder = padding.PKCS7(128).padder()
        padded = padder.update(data) + padder.finalize()
        enc = Cipher(algorithms.AES(self.key), modes.CBC(iv)).encryptor()
        return iv + enc.update(padded) + enc.finalize()

    def decrypt(self, blob: bytes) -> bytes:
        iv, ct = blob[:IV_SIZE], blob[IV_SIZE:]
        dec = Cipher(algorithms.AES(self.key), modes.CBC(iv)).decryptor()
        padded = dec.update(ct) + dec.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        return unpadder.update(padded) + unpadder.finalize()


def open_db(db_path: str = DB_FILE) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def ensure_tables(conn: sqlite3.Connection) -> None:
    with conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS keys(
                kid INTEGER PRIMARY KEY AUTOINCREMENT,
                key BLOB NOT NULL,
                exp INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                email TEXT UNIQUE,
                date_registered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_login TIMESTAMP
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS auth_logs(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                request_ip TEXT NOT NULL,
                request_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                user_id INTEGER,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
            """
        )


def make_enc_key(vault: KeyVault) -> bytes:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return vault.encrypt(pem)


def seed_keys(conn: sqlite3.Connection, vault: KeyVault) -> None:
    now = int(time.time())
    with conn:
        if conn.execute("SELECT COUNT(*) FROM keys WHERE exp > ?", (now,)).fetchone()[0] == 0:
            conn.execute("INSERT INTO keys (key, exp) VALUES (?, ?)", (make_enc_key(vault), now + 3600))
        if conn.execute("SELECT COUNT(*) FROM keys WHERE exp <= ?", (now,)).fetchone()[0] == 0:
            conn.execute("INSERT INTO keys (key, exp) VALUES (?, ?)", (make_enc_key(vault), now - 3600))


def b64u(num: int) -> str:
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def get_jwks(conn: sqlite3.Connection, vault: KeyVault) -> dict:
    now = int(time.time())
    rows = conn.execute("SELECT kid, key FROM keys WHERE exp > ?", (now,)).fetchall()
    jwks = []
    for kid, blob in rows:
        pem = vault.decrypt(bytes(blob))
        priv = serialization.load_pem_private_key(pem, password=None)
        pub_nums = priv.public_key().public_numbers()
        jwks.append({
            "kty": "RSA",
            "alg": "RS256",
            "use": "sig",
            "kid": str(kid),
            "n": b64u(pub_nums.n),
            "e": b64u(pub_nums.e),
        })
    return {"keys": jwks}


def create_user_credentials() -> tuple[str, str]:
    pw = str(uuid.uuid4())
    return pw, ph.hash(pw)


def insert_user(conn: sqlite3.Connection, username: str, email: str | None) -> tuple[int, dict]:
    if not username:
        return 400, {"error": "username is required"}
    pw, pw_hash = create_user_credentials()
    try:
        with conn:
            conn.execute(
                "INSERT INTO users (username, password_hash, email) VALUES (?, ?, ?)",
                (username, pw_hash, email),
            )
    except sqlite3.IntegrityError:
        return 409, {"error": "username or email already exists"}
    return 201, {"password": pw}


def handle_register_post(conn: sqlite3.Connection, raw_body: bytes) -> tuple[int, dict]:
    try:
        data = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return 400, {"error": "invalid JSON"}
    if not isinstance(data, dict):
        return 400, {"error": "JSON object expected"}
    return insert_user(conn, str(data.get("username", "")).strip(), data.get("email"))


def allow_auth_request(now: float | None = None) -> bool:
    cur = time.monotonic() if now is None else now
    while auth_times and (cur - auth_times[0]) >= WINDOW_SEC:
        auth_times.popleft()
    if len(auth_times) >= RATE_LIMIT:
        return False
    auth_times.append(cur)
    return True


def log_auth_request(conn: sqlite3.Connection, ip: str, user_id: int | None) -> None:
    with conn:
        conn.execute("INSERT INTO auth_logs (request_ip, user_id) VALUES (?, ?)", (ip, user_id))


def pick_key(conn: sqlite3.Connection, vault: KeyVault, expired: bool):
    now = int(time.time())
    sql = (
        "SELECT kid, key, exp FROM keys WHERE exp <= ? ORDER BY kid DESC LIMIT 1"
        if expired
        else "SELECT kid, key, exp FROM keys WHERE exp > ? ORDER BY kid DESC LIMIT 1"
    )
    row = conn.execute(sql, (now,)).fetchone()
    if row is None:
        exp = now - 3600 if expired else now + 3600
        blob = make_enc_key(vault)
        with conn:
            cur = conn.execute("INSERT INTO keys (key, exp) VALUES (?, ?)", (blob, exp))
            kid = cur.lastrowid
        pem = vault.decrypt(blob)
    else:
        kid, blob, exp = row
        pem = vault.decrypt(bytes(blob))
    return str(kid), serialization.load_pem_private_key(pem, password=None), int(exp)


def handle_auth_post(
    conn: sqlite3.Connection,
    vault: KeyVault,
    raw_body: bytes,
    query_string: str,
    ip: str,
) -> tuple[int, dict]:
    if not allow_auth_request():
        return 429, {"error": "Too Many Requests"}

    expired = parse_qs(query_string).get("expired", [""])[0].lower() in ("1", "true", "yes")
    body = {}
    if raw_body.strip():
        try:
            parsed = json.loads(raw_body.decode("utf-8"))
            if isinstance(parsed, dict):
                body = parsed
        except (UnicodeDecodeError, json.JSONDecodeError):
            pass

    username = body.get("username")
    password = body.get("password")
    user_id = None

    if username is not None:
        row = conn.execute("SELECT id, password_hash FROM users WHERE username = ?", (str(username),)).fetchone()
        if row is None or not password:
            return 401, {"error": "invalid credentials"}
        user_id, pw_hash = row
        try:
            ph.verify(pw_hash, str(password))
        except VerifyMismatchError:
            return 401, {"error": "invalid credentials"}
        with conn:
            conn.execute("UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?", (user_id,))

    kid, priv, exp = pick_key(conn, vault, expired)
    now_dt = datetime.datetime.now(datetime.timezone.utc)
    exp_dt = datetime.datetime.fromtimestamp(exp, tz=datetime.timezone.utc) if expired else now_dt + datetime.timedelta(minutes=15)
    claims = {"sub": str(username) if username else "user", "iat": int(now_dt.timestamp()), "exp": int(exp_dt.timestamp())}
    token = jwt.encode(claims, priv, algorithm="RS256", headers={"kid": kid})

    log_auth_request(conn, ip, user_id)
    return 200, {"token": token}


def make_handler(conn: sqlite3.Connection, vault: KeyVault):
    class Handler(BaseHTTPRequestHandler):
        def send_json(self, code: int, payload: dict) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if urlparse(self.path).path == "/.well-known/jwks.json":
                self.send_json(200, get_jwks(conn, vault))
            else:
                self.send_json(404, {"error": "not found"})

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            size = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(size) if size > 0 else b""
            ip = self.client_address[0] if self.client_address else "127.0.0.1"

            if parsed.path == "/register":
                code, payload = handle_register_post(conn, raw_body)
                self.send_json(code, payload)
            elif parsed.path == "/auth":
                code, payload = handle_auth_post(conn, vault, raw_body, parsed.query, ip)
                self.send_json(code, payload)
            else:
                self.send_json(404, {"error": "not found"})

        def log_message(self, format: str, *args) -> None:
            return

    return Handler


def main() -> None:
    vault = KeyVault()
    conn = open_db()
    ensure_tables(conn)
    seed_keys(conn, vault)
    srv = ThreadingHTTPServer((HOST, PORT), make_handler(conn, vault))
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
        conn.close()


if __name__ == "__main__":
    main()

