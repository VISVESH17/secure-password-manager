"""Key derivation: turns the master password into a 256-bit key with Argon2id."""
import os

from argon2.low_level import Type, hash_secret_raw

SALT_LEN = 16
KEY_LEN = 32
DEFAULT_PARAMS = {"time_cost": 3, "memory_cost": 64 * 1024, "parallelism": 4}


def new_salt() -> bytes:
    return os.urandom(SALT_LEN)


def derive_key(password: str, salt: bytes, params: dict) -> bytes:
    """Argon2id is slow and memory-hard, which makes brute force expensive."""
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        hash_len=KEY_LEN,
        type=Type.ID,
        **params,
    )
