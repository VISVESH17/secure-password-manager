import unittest

from vaultapp import sharing
from vaultapp.database import Database
from vaultapp.generator import generate_password
from vaultapp.vault import Vault, VaultError

FAST = {"time_cost": 1, "memory_cost": 1024, "parallelism": 1}  # tests only
MASTER = "correct horse battery"


def make_vault():
    vault = Vault(Database(":memory:"))
    vault.create(MASTER, FAST)
    return vault


class VaultTests(unittest.TestCase):
    def test_round_trip_and_no_plaintext(self):
        vault = make_vault()
        vault.add("github.com", "vis", "S3cret-value!")
        self.assertEqual(vault.entries()[0]["password"], "S3cret-value!")
        raw = vault.db.all_entries()[0][1]
        self.assertNotIn(b"S3cret-value!", raw)
        self.assertNotIn(b"github.com", raw)

    def test_wrong_password_and_lock(self):
        vault = make_vault()
        vault.lock()
        with self.assertRaises(VaultError):
            vault.entries()
        with self.assertRaises(VaultError):
            vault.unlock("wrong password here")

    def test_change_master(self):
        vault = make_vault()
        vault.add("a", "b", "c")
        vault.change_master(MASTER, "a brand new passphrase")
        vault.lock()
        vault.unlock("a brand new passphrase")
        self.assertEqual(vault.entries()[0]["password"], "c")

    def test_tampering_detected(self):
        vault = make_vault()
        entry_id = vault.add("a", "b", "c")
        blob = bytearray(vault.db.all_entries()[0][1])
        blob[-1] ^= 1
        vault.db.put_entry(entry_id, bytes(blob))
        with self.assertRaises(VaultError):
            vault.entries()

    def test_sharing(self):
        alice, bob = make_vault(), make_vault()
        record = {"site": "wifi", "username": "lab", "password": "p@ss"}
        package = sharing.seal(record, bob.public_key(), alice.private_key())
        self.assertEqual(sharing.open_share(package, bob.private_key(), alice.public_key()), record)
        with self.assertRaises(sharing.ShareError):  # wrong sender
            sharing.open_share(package, bob.private_key(), bob.public_key())
        with self.assertRaises(sharing.ShareError):  # wrong receiver
            sharing.open_share(package, alice.private_key(), alice.public_key())

    def test_generator(self):
        self.assertEqual(len(generate_password(24)), 24)


if __name__ == "__main__":
    unittest.main()
