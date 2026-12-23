"""Menu-driven command line interface."""
import getpass
import sys
from pathlib import Path

from . import sharing
from .database import Database
from .generator import generate_password
from .vault import Vault, VaultError

MENU = """
1) Add entry          5) Change master password
2) List entries       6) Export my public key
3) Show password      7) Share an entry
4) Delete entry       8) Import a shared entry
0) Lock and exit
"""


def new_master() -> str:
    first = getpass.getpass("New master password (12+ characters): ")
    if first != getpass.getpass("Repeat it: "):
        raise VaultError("Passwords do not match.")
    return first


def pick(vault: Vault) -> dict:
    items = vault.entries()
    if not items:
        raise VaultError("The vault is empty.")
    for number, item in enumerate(items, 1):
        print(f"  {number}. {item['site']} ({item['username']})")
    choice = input("Number: ").strip()
    if not choice.isdecimal() or not 1 <= int(choice) <= len(items):
        raise VaultError("Invalid number.")
    return items[int(choice) - 1]


def handle(vault: Vault, choice: str):
    if choice == "1":
        site = input("Site: ").strip()
        username = input("Username: ").strip()
        password = getpass.getpass("Password (blank = generate): ") or generate_password()
        vault.add(site, username, password)
        print("Saved.")
    elif choice == "2":
        for item in vault.entries():
            print(f"  {item['site']} ({item['username']})")
    elif choice == "3":
        print("Password:", pick(vault)["password"])
    elif choice == "4":
        item = pick(vault)
        if input(f"Delete {item['site']}? (y/N): ").lower() == "y":
            vault.delete(item["id"])
            print("Deleted.")
    elif choice == "5":
        vault.change_master(getpass.getpass("Current master password: "), new_master())
        print("Master password changed.")
    elif choice == "6":
        path = Path(input("Save as (e.g. me.pem): ").strip())
        path.write_bytes(vault.public_key())
        print("Fingerprint:", sharing.fingerprint(vault.public_key()))
    elif choice == "7":
        item = pick(vault)
        public = Path(input("Receiver's public key file: ").strip()).read_bytes()
        print("Receiver fingerprint:", sharing.fingerprint(public))
        if input("Does it match what they told you? (y/N): ").lower() != "y":
            return
        record = {k: item[k] for k in ("site", "username", "password")}
        out = Path(input("Save package as (e.g. wifi.share): ").strip())
        out.write_bytes(sharing.seal(record, public, vault.private_key()))
        print("Package created.")
    elif choice == "8":
        package = Path(input("Package file: ").strip()).read_bytes()
        sender = Path(input("Sender's public key file: ").strip()).read_bytes()
        print("Sender fingerprint:", sharing.fingerprint(sender))
        if input("Does it match what they told you? (y/N): ").lower() != "y":
            return
        record = sharing.open_share(package, vault.private_key(), sender)
        vault.add(record["site"], record["username"], record["password"])
        print("Imported", record["site"])
    else:
        print("Unknown option.")


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "vault.db"
    db = Database(path)
    vault = Vault(db)
    try:
        if vault.exists:
            vault.unlock(getpass.getpass("Master password: "))
        else:
            print("Creating a new vault. A forgotten master password cannot be recovered.")
            vault.create(new_master())
        while True:
            print(MENU)
            choice = input("> ").strip()
            if choice == "0":
                break
            try:
                handle(vault, choice)
            except (VaultError, sharing.ShareError, OSError, ValueError) as error:
                print("Error:", error)
    except VaultError as error:
        print("Error:", error)
    except (KeyboardInterrupt, EOFError):
        print()
    finally:
        vault.lock()
        db.close()
