#!/usr/bin/env python3
"""
Simple Password Manager (Local Vault)
- PBKDF2-HMAC-SHA256 for key derivation
- ChaCha20-Poly1305 for authenticated encryption

Vault file format (JSON):
{
  "version": 1,
  "kdf": {
    "name": "pbkdf2_hmac_sha256",
    "salt_b64": "...",
    "iterations": 300000
  },
  "cipher": {
    "name": "chacha20_poly1305",
    "nonce_b64": "...",
    "ciphertext_b64": "..."
  }
}

Plaintext structure (JSON):
{
  "entries": {
     "label": {"username": "...", "password": "...", "notes": "..."}
  }
}
"""

import argparse
import base64
import getpass
import json
import os
import sys
from dataclasses import dataclass
from typing import Dict, Any, Optional

from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.exceptions import InvalidTag


DEFAULT_ITERATIONS = 300_000
SALT_LEN = 16
KEY_LEN = 32
NONCE_LEN = 12


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("utf-8")


def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("utf-8"))


def derive_key(password: str, salt: bytes, iterations: int) -> bytes:
    if iterations < 100_000:
        # Guardrail for obvious misconfiguration
        raise ValueError("PBKDF2 iterations too low; must be >= 100,000 for this project.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LEN,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


@dataclass
class Vault:
    version: int
    salt: bytes
    iterations: int
    nonce: bytes
    ciphertext: bytes

    @staticmethod
    def new_empty(password: str, iterations: int = DEFAULT_ITERATIONS) -> "Vault":
        salt = os.urandom(SALT_LEN)
        key = derive_key(password, salt, iterations)

        plaintext = json.dumps({"entries": {}}, ensure_ascii=False).encode("utf-8")

        nonce = os.urandom(NONCE_LEN)
        aead = ChaCha20Poly1305(key)
        ciphertext = aead.encrypt(nonce, plaintext, associated_data=None)

        return Vault(
            version=1,
            salt=salt,
            iterations=iterations,
            nonce=nonce,
            ciphertext=ciphertext,
        )

    def to_json(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "kdf": {
                "name": "pbkdf2_hmac_sha256",
                "salt_b64": b64e(self.salt),
                "iterations": self.iterations,
            },
            "cipher": {
                "name": "chacha20_poly1305",
                "nonce_b64": b64e(self.nonce),
                "ciphertext_b64": b64e(self.ciphertext),
            },
        }

    @staticmethod
    def from_json(obj: Dict[str, Any]) -> "Vault":
        try:
            version = int(obj["version"])
            kdf_obj = obj["kdf"]
            cipher_obj = obj["cipher"]

            if kdf_obj.get("name") != "pbkdf2_hmac_sha256":
                raise ValueError("Unsupported KDF.")
            if cipher_obj.get("name") != "chacha20_poly1305":
                raise ValueError("Unsupported cipher.")

            salt = b64d(kdf_obj["salt_b64"])
            iterations = int(kdf_obj["iterations"])
            nonce = b64d(cipher_obj["nonce_b64"])
            ciphertext = b64d(cipher_obj["ciphertext_b64"])

            if len(salt) < 8 or len(nonce) != NONCE_LEN:
                raise ValueError("Corrupt vault parameters.")

            return Vault(version, salt, iterations, nonce, ciphertext)
        except KeyError as e:
            raise ValueError(f"Missing vault field: {e}") from e


def load_vault(path: str) -> Vault:
    with open(path, "r", encoding="utf-8") as f:
        obj = json.load(f)
    return Vault.from_json(obj)


def save_vault(path: str, vault: Vault) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(vault.to_json(), f, indent=2)
    os.replace(tmp, path)


def decrypt_entries(vault: Vault, password: str) -> Dict[str, Any]:
    key = derive_key(password, vault.salt, vault.iterations)
    aead = ChaCha20Poly1305(key)
    try:
        plaintext = aead.decrypt(vault.nonce, vault.ciphertext, associated_data=None)
    except InvalidTag:
        raise ValueError("Incorrect master password or vault has been tampered with.")
    obj = json.loads(plaintext.decode("utf-8"))
    if "entries" not in obj or not isinstance(obj["entries"], dict):
        raise ValueError("Vault plaintext format invalid.")
    return obj


def encrypt_entries(
    vault: Vault,
    password: str,
    entries_obj: Dict[str, Any],
) -> Vault:
    key = derive_key(password, vault.salt, vault.iterations)
    plaintext = json.dumps(entries_obj, ensure_ascii=False).encode("utf-8")
    nonce = os.urandom(NONCE_LEN)
    aead = ChaCha20Poly1305(key)
    ciphertext = aead.encrypt(nonce, plaintext, associated_data=None)

    return Vault(
        version=vault.version,
        salt=vault.salt,
        iterations=vault.iterations,
        nonce=nonce,
        ciphertext=ciphertext,
    )


def cmd_init(args):
    if os.path.exists(args.vault):
        print("Vault already exists. Aborting.")
        sys.exit(1)

    pw1 = getpass.getpass("Create master password: ")
    pw2 = getpass.getpass("Re-enter master password: ")
    if pw1 != pw2 or not pw1:
        print("Passwords do not match or are empty.")
        sys.exit(1)

    vault = Vault.new_empty(pw1, iterations=args.iterations)
    save_vault(args.vault, vault)
    print(f"[+] Created vault at {args.vault}")


def cmd_list(args):
    vault = load_vault(args.vault)
    pw = getpass.getpass("Master password: ")
    entries_obj = decrypt_entries(vault, pw)

    labels = sorted(entries_obj["entries"].keys())
    if not labels:
        print("(empty)")
        return
    for lbl in labels:
        print(lbl)


def cmd_get(args):
    vault = load_vault(args.vault)
    pw = getpass.getpass("Master password: ")
    entries_obj = decrypt_entries(vault, pw)

    entry = entries_obj["entries"].get(args.label)
    if not entry:
        print("No such entry.")
        sys.exit(1)

    print(f"Label: {args.label}")
    print(f"Username: {entry.get('username','')}")
    print(f"Password: {entry.get('password','')}")
    notes = entry.get("notes", "")
    if notes:
        print(f"Notes: {notes}")


def cmd_add(args):
    vault = load_vault(args.vault)
    pw = getpass.getpass("Master password: ")
    entries_obj = decrypt_entries(vault, pw)

    label = args.label.strip()
    if not label:
        print("Label cannot be empty.")
        sys.exit(1)

    username = args.username if args.username is not None else input("Username: ").strip()
    password = args.password if args.password is not None else getpass.getpass("Password to store: ")
    notes = args.notes if args.notes is not None else input("Notes (optional): ").strip()

    entries_obj["entries"][label] = {
        "username": username,
        "password": password,
        "notes": notes,
    }

    new_vault = encrypt_entries(vault, pw, entries_obj)
    save_vault(args.vault, new_vault)
    print("[+] Entry saved.")


def cmd_remove(args):
    vault = load_vault(args.vault)
    pw = getpass.getpass("Master password: ")
    entries_obj = decrypt_entries(vault, pw)

    if args.label not in entries_obj["entries"]:
        print("No such entry.")
        sys.exit(1)

    del entries_obj["entries"][args.label]
    new_vault = encrypt_entries(vault, pw, entries_obj)
    save_vault(args.vault, new_vault)
    print("[+] Entry removed.")


def cmd_change_master(args):
    vault = load_vault(args.vault)

    old_pw = getpass.getpass("Current master password: ")
    entries_obj = decrypt_entries(vault, old_pw)

    new_pw1 = getpass.getpass("New master password: ")
    new_pw2 = getpass.getpass("Re-enter new master password: ")
    if new_pw1 != new_pw2 or not new_pw1:
        print("Passwords do not match or are empty.")
        sys.exit(1)

    # New salt + same iteration policy (or allow override)
    new_salt = os.urandom(SALT_LEN)
    iterations = args.iterations if args.iterations else vault.iterations

    # Build a fresh vault using new KDF parameters
    key = derive_key(new_pw1, new_salt, iterations)
    plaintext = json.dumps(entries_obj, ensure_ascii=False).encode("utf-8")
    nonce = os.urandom(NONCE_LEN)
    aead = ChaCha20Poly1305(key)
    ciphertext = aead.encrypt(nonce, plaintext, associated_data=None)

    new_vault = Vault(
        version=1,
        salt=new_salt,
        iterations=iterations,
        nonce=nonce,
        ciphertext=ciphertext,
    )
    save_vault(args.vault, new_vault)
    print("[+] Master password changed.")


def build_parser():
    p = argparse.ArgumentParser(description="Simple Password Manager (PBKDF2 + ChaCha20-Poly1305)")
    p.add_argument("--vault", default="vault.json", help="Path to vault file")

    sub = p.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Create a new empty vault")
    p_init.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS)
    p_init.set_defaults(func=cmd_init)

    p_list = sub.add_parser("list", help="List entry labels")
    p_list.set_defaults(func=cmd_list)

    p_get = sub.add_parser("get", help="Retrieve an entry by label")
    p_get.add_argument("label")
    p_get.set_defaults(func=cmd_get)

    p_add = sub.add_parser("add", help="Add or overwrite an entry")
    p_add.add_argument("label")
    p_add.add_argument("--username")
    p_add.add_argument("--password")
    p_add.add_argument("--notes")
    p_add.set_defaults(func=cmd_add)

    p_rm = sub.add_parser("remove", help="Remove an entry")
    p_rm.add_argument("label")
    p_rm.set_defaults(func=cmd_remove)

    p_ch = sub.add_parser("change-master", help="Change the master password and re-encrypt vault")
    p_ch.add_argument("--iterations", type=int)
    p_ch.set_defaults(func=cmd_change_master)

    return p


def main():
    parser = build_parser()
    args = parser.parse_args()
    try:
        args.func(args)
    except FileNotFoundError:
        print("Vault not found. Run `init` first.")
        sys.exit(1)
    except ValueError as e:
        print(f"Error: {e}")
        sys.exit(1)
    except Exception:
        print("Unexpected error.")
        raise


if __name__ == "__main__":
    main()
