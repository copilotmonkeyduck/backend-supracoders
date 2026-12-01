import hashlib
import sqlite3

schema = """
CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        first_name TEXT NOT NULL,
        last_name TEXT NOT NULL,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS records (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        name TEXT NOT NULL,
        description TEXT NOT NULL,
        quantity INTEGER NOT NULL DEFAULT 0,
        FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);
"""

allowed = {
        "users": {"id", "first_name", "last_name", "username", "password_hash"},
        "records": {"id", "user_id", "name", "description", "quantity"},
}


def hash_password(password):
        return hashlib.sha256(password.encode("utf-8")).hexdigest()


def verify_password(stored_hash, password):
        return stored_hash == hash_password(password)


class Database:
        def __init__(self, db_path="crud.db"):
                self.db_path = db_path

        def connect(self):
                conn = sqlite3.connect(self.db_path)
                conn.executescript(schema)
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA foreign_keys = ON;")
                return conn

        def check(self, table, cols=()):
                if table not in allowed or not set(cols) <= allowed[table]:
                        raise ValueError(f"Invalid table or columns: '{table}'")

        def create(self, table, data):
                self.check(table, data)
                cols = ", ".join(data)
                qs = ", ".join("?" for _ in data)
                with self.connect() as conn:
                        return conn.execute(
                                f"INSERT INTO {table} ({cols}) VALUES ({qs})",
                                tuple(data.values()),
                        ).lastrowid

        def read(self, table, filters=None):
                filters = filters or {}
                self.check(table, filters)
                sql = f"SELECT * FROM {table}"
                if filters:
                        sql += " WHERE " + " AND ".join(f"{k} = ?" for k in filters)
                with self.connect() as conn:
                        return [
                                dict(r)
                                for r in conn.execute(
                                        sql + " ORDER BY id DESC", tuple(filters.values())
                                ).fetchall()
                        ]

        def update(self, table, record_id, data):
                self.check(table, data)
                sets = ", ".join(f"{k} = ?" for k in data)
                with self.connect() as conn:
                        return conn.execute(
                                f"UPDATE {table} SET {sets} WHERE id = ?",
                                (*data.values(), record_id),
                        ).rowcount

        def delete(self, table, record_id):
                self.check(table)
                with self.connect() as conn:
                        return conn.execute(
                                f"DELETE FROM {table} WHERE id = ?", (record_id,)
                        ).rowcount


def populate_database(db):
        cody = db.create(
                "users",
                {
                        "first_name": "cody",
                        "last_name": "ydoc",
                        "username": "cody",
                        "password_hash": hash_password("p"),
                },
        )
        mody = db.create(
                "users",
                {
                        "first_name": "mody",
                        "last_name": "ydom",
                        "username": "mody",
                        "password_hash": hash_password("p"),
                },
        )
        items = [
                (cody, "Orbital Telemetry Terminal", "Tracks low-earth orbit satellite passes and ground station links.", 2),
                (cody, "Hardware Security Key", "FIDO2 USB-C token for zero-trust mission network access.", 15),
                (mody, "Packet Capture Sensor", "Passive network tap monitoring enclave traffic for anomalies.", 4),
                (mody, "Satellite Encryption Module", "Hardened space-to-ground cryptographic key loader used to authenticate orbital command uplinks, protect telemetry streams, and rotate mission encryption keys across remote ground stations.", 1),
        ]
        for uid, name, desc, qty in items:
                db.create(
                        "records",
                        {"user_id": uid, "name": name, "description": desc, "quantity": qty},
                )
