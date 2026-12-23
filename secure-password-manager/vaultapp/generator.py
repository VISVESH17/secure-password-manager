"""Random password generator using the OS secure random source."""
import secrets
import string

SYMBOLS = "!@#$%^&*()-_=+[]{}"
GROUPS = (string.ascii_lowercase, string.ascii_uppercase, string.digits, SYMBOLS)


def generate_password(length: int = 20) -> str:
    if length < 12:
        raise ValueError("Use at least 12 characters.")
    alphabet = "".join(GROUPS)
    while True:
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in group for c in password) for group in GROUPS):
            return password
