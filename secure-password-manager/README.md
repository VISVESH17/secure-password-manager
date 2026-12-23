# Secure Password Manager

A command-line password manager written in Python.

## Run
    pip install -r requirements.txt
    python main.py                      # uses vault.db
    python -m unittest discover -v      # tests

## Design
    master password --Argon2id--> KEK --unwraps--> vault key --AES-256-GCM--> entries

| File | Job |
|---|---|
| vaultapp/kdf.py | Argon2id key derivation |
| vaultapp/aes.py | AES-256-GCM encryption |
| vaultapp/sharing.py | RSA-3072 (OAEP + PSS) sharing |
| vaultapp/vault.py | Vault logic |
| vaultapp/database.py | SQLite storage |
| vaultapp/generator.py | Password generator |
| vaultapp/cli.py | Menu interface |

## What it protects against
- Stolen database: entries, including site names, are encrypted.
- Edited or swapped rows: the GCM tag check fails.
- Forged share files: the RSA signature check fails.

## Limitations
- No protection against malware or a keylogger on your machine.
- Python cannot reliably wipe keys from memory.
- Deleted rows or a restored old copy of the database are not detected.
- Shown passwords stay in the terminal history on screen.
- Learning project, not audited. Do not store real passwords in it yet.
