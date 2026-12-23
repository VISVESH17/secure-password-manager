"""Vault logic.

master password --Argon2id--> KEK --unwraps--> vault key --AES-GCM--> entries
"""
import json
import uuid

from cryptography.exceptions import InvalidTag

from . import aes, kdf, sharing
from .database import Database

MIN_MASTER_LEN = 12


class VaultError(Exception):
    pass


class Vault:
    def __init__(self, db: Database):
        self.db = db
        self._key = None

    @property
    def exists(self) -> bool:
        return self.db.get_meta("wrapped_key") is not None

    def create(self, master: str, params: dict = None):
        if self.exists:
            raise VaultError("A vault already exists.")
        key = aes.new_key()
        private_pem = sharing.generate_private_key()
        values = self._wrap(master, key, params or kdf.DEFAULT_PARAMS)
        values["private_key"] = aes.encrypt(key, private_pem, b"private_key")
        self.db.set_meta(values)
        self._key = key

    def unlock(self, master: str):
        if not self.exists:
            raise VaultError("No vault found.")
        params_json = self.db.get_meta("kdf_params")
        kek = kdf.derive_key(master, self.db.get_meta("salt"), json.loads(params_json))
        try:
            self._key = aes.decrypt(kek, self.db.get_meta("wrapped_key"), params_json)
        except InvalidTag:
            raise VaultError("Wrong master password, or the vault was tampered with.") from None

    def lock(self):
        self._key = None

    def change_master(self, old: str, new: str):
        """Re-wraps the vault key only, so entries do not need re-encrypting."""
        self.unlock(old)
        params = json.loads(self.db.get_meta("kdf_params"))
        self.db.set_meta(self._wrap(new, self._key, params))

    def add(self, site: str, username: str, password: str) -> str:
        entry_id = uuid.uuid4().hex
        record = {"site": site, "username": username, "password": password}
        blob = aes.encrypt(self._require_key(), json.dumps(record).encode(), entry_id.encode())
        self.db.put_entry(entry_id, blob)
        return entry_id

    def entries(self) -> list:
        key = self._require_key()
        result = []
        for entry_id, blob in self.db.all_entries():
            try:
                # The id is authenticated, so rows cannot be swapped unnoticed.
                record = json.loads(aes.decrypt(key, blob, entry_id.encode()))
            except InvalidTag:
                raise VaultError(f"Entry {entry_id[:8]} failed the integrity check.") from None
            result.append({"id": entry_id, **record})
        return sorted(result, key=lambda e: e["site"].lower())

    def delete(self, entry_id: str) -> bool:
        self._require_key()
        return self.db.delete_entry(entry_id)

    def private_key(self) -> bytes:
        return aes.decrypt(self._require_key(), self.db.get_meta("private_key"), b"private_key")

    def public_key(self) -> bytes:
        return sharing.public_from_private(self.private_key())

    def _require_key(self) -> bytes:
        if self._key is None:
            raise VaultError("Vault is locked.")
        return self._key

    @staticmethod
    def _wrap(master: str, key: bytes, params: dict) -> dict:
        if len(master) < MIN_MASTER_LEN:
            raise VaultError(f"Master password needs at least {MIN_MASTER_LEN} characters.")
        salt = kdf.new_salt()
        params_json = json.dumps(params).encode()
        kek = kdf.derive_key(master, salt, params)
        return {"salt": salt, "kdf_params": params_json,
                "wrapped_key": aes.encrypt(kek, key, params_json)}
