"""Share one entry with another user (hybrid encryption).

AES-256-GCM encrypts the entry, RSA-OAEP encrypts the AES key,
and RSA-PSS signs the package so the receiver knows who sent it.
"""
import base64
import json

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from . import aes

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


class ShareError(Exception):
    pass


def generate_private_key() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    # Unencrypted PEM stays in memory; the vault encrypts it before saving.
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def public_from_private(private_pem: bytes) -> bytes:
    key = serialization.load_pem_private_key(private_pem, password=None)
    return key.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)


def fingerprint(public_pem: bytes) -> str:
    """SHA-256 of the public key. Compare it with the owner by phone or in person."""
    der = serialization.load_pem_public_key(public_pem).public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    digest = hashes.Hash(hashes.SHA256())
    digest.update(der)
    return digest.finalize().hex()


def seal(record: dict, recipient_public: bytes, sender_private: bytes) -> bytes:
    session_key = aes.new_key()
    recipient = fingerprint(recipient_public)
    ciphertext = aes.encrypt(session_key, json.dumps(record).encode(), recipient.encode())
    wrapped = serialization.load_pem_public_key(recipient_public).encrypt(session_key, OAEP)
    body = json.dumps({"recipient": recipient,
                       "key": base64.b64encode(wrapped).decode(),
                       "data": base64.b64encode(ciphertext).decode()})
    signer = serialization.load_pem_private_key(sender_private, password=None)
    signature = signer.sign(body.encode(), PSS, hashes.SHA256())
    return json.dumps({"body": body, "signature": base64.b64encode(signature).decode()}).encode()


def open_share(package: bytes, recipient_private: bytes, sender_public: bytes) -> dict:
    try:
        outer = json.loads(package)
        serialization.load_pem_public_key(sender_public).verify(
            base64.b64decode(outer["signature"]), outer["body"].encode(), PSS, hashes.SHA256())
        body = json.loads(outer["body"])
        if body["recipient"] != fingerprint(public_from_private(recipient_private)):
            raise ShareError("This package was made for someone else.")
        key = serialization.load_pem_private_key(recipient_private, password=None)
        session_key = key.decrypt(base64.b64decode(body["key"]), OAEP)
        plain = aes.decrypt(session_key, base64.b64decode(body["data"]), body["recipient"].encode())
        return json.loads(plain)
    except InvalidSignature:
        raise ShareError("Signature check failed: wrong sender or modified file.") from None
    except (InvalidTag, KeyError, ValueError, TypeError):
        raise ShareError("The package is damaged or invalid.") from None
