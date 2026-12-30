"""Hash a password, or check a password against a hash.

Same algorithm and settings as the backend (argon2id, m=65536, t=3, p=4),
so hashes work both ways between this script and the project.

    python main.py hash
    python main.py check

Both ask for the values, so nothing lands in the shell history.
"""

import argparse
import getpass
import sys

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)


def hash_password(password: str) -> str:
    return hasher.hash(password)


def check_password(password: str, hashed: str) -> bool:
    """True if the password matches. Raises if the hash itself is broken."""
    try:
        return hasher.verify(hashed, password)
    except VerifyMismatchError:
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Argon2id password hash / check")
    commands = parser.add_subparsers(dest="command", required=True)

    hash_cmd = commands.add_parser("hash", help="make a hash from a password")
    hash_cmd.add_argument("password", nargs="?", help="asked for if left out")

    check_cmd = commands.add_parser("check", help="check a password against a hash")
    check_cmd.add_argument("password", nargs="?", help="asked for if left out")
    check_cmd.add_argument("hash", nargs="?", help="use single quotes: '$argon2id$...'")

    args = parser.parse_args()
    password = args.password or getpass.getpass("Password: ")
    if not password:
        print("ERROR: empty password", file=sys.stderr)
        return 2

    if args.command == "hash":
        print(hash_password(password))
        return 0

    hashed = (args.hash or input("Hash: ")).strip()
    try:
        matches = check_password(password, hashed)
    except (InvalidHashError, VerificationError):
        print("ERROR: not a valid argon2 hash", file=sys.stderr)
        return 2

    print("MATCH" if matches else "NO MATCH")
    return 0 if matches else 1


if __name__ == "__main__":
    sys.exit(main())
