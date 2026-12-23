"""SQLite storage. Only ciphertext and public KDF settings are ever written."""
import os
import sqlite3


class Database:
    def __init__(self, path: str):
        if path != ":memory:" and not os.path.exists(path):
            # Create the file readable by the owner only.
            os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))
        self.conn = sqlite3.connect(path)
        with self.conn:
            self.conn.execute("CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, value BLOB NOT NULL)")
            self.conn.execute("CREATE TABLE IF NOT EXISTS entries (id TEXT PRIMARY KEY, data BLOB NOT NULL)")

    def get_meta(self, name: str):
        row = self.conn.execute("SELECT value FROM meta WHERE name = ?", (name,)).fetchone()
        return row[0] if row else None

    def set_meta(self, values: dict):
        """Writes all values in one transaction."""
        with self.conn:
            self.conn.executemany("INSERT OR REPLACE INTO meta VALUES (?, ?)", list(values.items()))

    def put_entry(self, entry_id: str, data: bytes):
        with self.conn:
            self.conn.execute("INSERT OR REPLACE INTO entries VALUES (?, ?)", (entry_id, data))

    def all_entries(self):
        return self.conn.execute("SELECT id, data FROM entries").fetchall()

    def delete_entry(self, entry_id: str) -> bool:
        with self.conn:
            return self.conn.execute("DELETE FROM entries WHERE id = ?", (entry_id,)).rowcount > 0

    def close(self):
        self.conn.close()
