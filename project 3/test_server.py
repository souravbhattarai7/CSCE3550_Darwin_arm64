import json
import os
import sqlite3
import uuid
from argon2 import PasswordHasher
import server
def _make_db():
    conn = sqlite3.connect(":memory:")
    server.ensure_tables(conn)
    return conn

def test_key_vault():
    os.environ["NOT_MY_KEY"] = "test-secret-key"
    vault = server.KeyVault()
    pem = b"-----BEGIN PRIVATE KEY-----\nTESTKEY\n-----END PRIVATE KEY-----"

    enc1 = vault.encrypt(pem)
    enc2 = vault.encrypt(pem)

    assert enc1 != enc2
    assert pem not in enc1
    assert vault.decrypt(enc1) == pem
    assert vault.decrypt(enc2) == pem

def test_tables():
    conn = _make_db()
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('users', 'auth_logs')"
    ).fetchall()
    conn.close()
    assert {r[0] for r in rows} == {"users", "auth_logs"}

def test_register_user():
    conn = _make_db()
    body = json.dumps({"username": "testuser", "email": "testuser@example.com"}).encode("utf-8")
    status, data = server.handle_register_post(conn, body)

    assert status in (200, 201)
    assert "password" in data
    assert uuid.UUID(data["password"]).version == 4

    row = conn.execute(
        "SELECT id, username, password_hash, email FROM users WHERE username = ?",
        ("testuser",),
    ).fetchone()
    conn.close()

    assert row is not None
    assert row[1] == "testuser"
    assert row[3] == "testuser@example.com"
    assert PasswordHasher().verify(row[2], data["password"])

def test_register_errors():
    conn = _make_db()
    body = json.dumps({"username": "dupuser", "email": "dup@example.com"}).encode("utf-8")
    s1, _ = server.handle_register_post(conn, body)
    s2, _ = server.handle_register_post(conn, body)
    s3, _ = server.handle_register_post(conn, b"not-json")
    conn.close()

    assert s1 in (200, 201)
    assert s2 in (400, 409)
    assert s3 == 400

def test_auth_log_and_rate_limit():
    conn = _make_db()
    server._auth_request_times.clear()

    for i in range(10):
        assert server.allow_auth_request(now=50.0 + i * 0.05) is True

    assert server.allow_auth_request(now=50.49) is False
    assert server.allow_auth_request(now=51.05) is True

    server.log_auth_request(conn, "127.0.0.1", None)
    logs = conn.execute("SELECT request_ip, user_id FROM auth_logs").fetchall()
    conn.close()

    assert logs == [("127.0.0.1", None)]
