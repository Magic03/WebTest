"""Tiny SQLite storage for the NS server list (no ORM, stdlib only)."""
import re
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from threading import Lock

from .config import settings

_LOCK = Lock()
_NAME_RE = re.compile(r"^[A-Za-z0-9 .:_\-]{1,64}$")


def _valid_ip(ip: str) -> bool:
    try:
        if ":" in ip:  # IPv6
            import ipaddress
            ipaddress.IPv6Address(ip)
            return True
        parts = ip.split(".")
        return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


@contextmanager
def db():
    Path(settings.db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(settings.db_path, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with db() as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS ns_servers (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   name TEXT NOT NULL,
                   ip TEXT NOT NULL UNIQUE,
                   enabled INTEGER NOT NULL DEFAULT 1
               )"""
        )
        cur = conn.execute("SELECT COUNT(*) AS c FROM ns_servers")
        if cur.fetchone()["c"] == 0:
            for ip in [s.strip() for s in settings.default_ns_servers.split(",") if s.strip()]:
                conn.execute(
                    "INSERT OR IGNORE INTO ns_servers (name, ip) VALUES (?, ?)",
                    (f"NS {ip}", ip),
                )


def list_servers(enabled_only: bool = False) -> list[dict]:
    q = "SELECT id, name, ip, enabled FROM ns_servers"
    if enabled_only:
        q += " WHERE enabled = 1"
    q += " ORDER BY id"
    with db() as conn:
        return [dict(r) for r in conn.execute(q)]


def add_server(name: str, ip: str) -> dict:
    name = name.strip()
    ip = ip.strip()
    if not _NAME_RE.match(name):
        raise ValueError("Некорректное имя сервера")
    if not _valid_ip(ip):
        raise ValueError("Некорректный IP-адрес")
    with _LOCK, db() as conn:
        try:
            cur = conn.execute(
                "INSERT INTO ns_servers (name, ip) VALUES (?, ?)", (name, ip)
            )
        except sqlite3.IntegrityError:
            raise ValueError("Сервер с таким IP уже добавлен")
        return {"id": cur.lastrowid, "name": name, "ip": ip, "enabled": 1}


def update_server(server_id: int, name: str | None, ip: str | None,
                  enabled: bool | None) -> dict:
    with _LOCK, db() as conn:
        row = conn.execute(
            "SELECT * FROM ns_servers WHERE id = ?", (server_id,)
        ).fetchone()
        if row is None:
            raise KeyError("Сервер не найден")
        new_name = row["name"] if name is None else name.strip()
        new_ip = row["ip"] if ip is None else ip.strip()
        new_en = row["enabled"] if enabled is None else int(bool(enabled))
        if not _NAME_RE.match(new_name):
            raise ValueError("Некорректное имя сервера")
        if not _valid_ip(new_ip):
            raise ValueError("Некорректный IP-адрес")
        try:
            conn.execute(
                "UPDATE ns_servers SET name=?, ip=?, enabled=? WHERE id=?",
                (new_name, new_ip, new_en, server_id),
            )
        except sqlite3.IntegrityError:
            raise ValueError("Сервер с таким IP уже добавлен")
        return {"id": server_id, "name": new_name, "ip": new_ip, "enabled": new_en}


def delete_server(server_id: int) -> bool:
    with _LOCK, db() as conn:
        cur = conn.execute("DELETE FROM ns_servers WHERE id = ?", (server_id,))
        return cur.rowcount > 0
