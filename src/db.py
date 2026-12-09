"""Ініціалізація демонстраційної БД.

Паролі зберігаються стійким хешем (PBKDF2 через Werkzeug) із сіллю —
виправлення STOR-1 (OWASP A07). У baseline-версії паролі зберігалися
відкритим текстом.
"""
import os
import pathlib
import sqlite3

from werkzeug.security import generate_password_hash

DB_PATH = os.environ.get("DB_PATH", "demo.sqlite3")

pathlib.Path(DB_PATH).unlink(missing_ok=True)
conn = sqlite3.connect(DB_PATH)
cur = conn.cursor()
cur.executescript(
    """
    CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL  -- тепер зберігається хеш PBKDF2, а не відкритий текст
    );
    CREATE TABLE posts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        body TEXT NOT NULL
    );
    INSERT INTO posts(title, body) VALUES
        ('Welcome', 'This is a demo post.'),
        ('Security Tips', 'Never trust user input. Use parameterized queries.');
    """
)
for username, password in [("alice", "alice123"), ("bob", "bob12345")]:
    cur.execute("INSERT INTO users(username, password) VALUES (?, ?)",
                (username, generate_password_hash(password)))
conn.commit()
conn.close()
print(f"Initialized SQLite DB at {DB_PATH}")
