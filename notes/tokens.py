"""Access tokens. Only their hashes are stored, and every token expires.

python -m notes.tokens add mia --days 30
python -m notes.tokens list
python -m notes.tokens revoke 1a2b3c4d
python -m notes.tokens clean              (removes expired tokens)

To rotate a token: add a new one, switch the client over, then revoke the old one.
"""

import argparse
import hashlib
import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path


MAX_DAYS = 365    # "every token expires" means nothing if a token may live for 1,000 years


def token_file():
    return Path(os.environ.get("TOKEN_FILE", "tokens.json"))


def load():
    path = token_file()
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else []


def save(entries):
    token_file().write_text(json.dumps(entries, indent=2), encoding="utf-8")


def fingerprint(token):
    # A fast hash is fine here: the tokens are long and random, so they cannot be guessed like passwords
    return hashlib.sha256(token.encode()).hexdigest()


def add(user, days, now=None):
    if not 1 <= days <= MAX_DAYS:
        raise ValueError("a token can be valid for 1 to {0} days".format(MAX_DAYS))
    token = secrets.token_urlsafe(32)
    expires = (now or datetime.now(timezone.utc)) + timedelta(days=days)
    save(load() + [{"id": secrets.token_hex(4), "user": user, "hash": fingerprint(token),
                    "expires": expires.isoformat(timespec="seconds")}])
    return token


def revoke(token_id):
    entries = load()
    left = [entry for entry in entries if entry["id"] != token_id]
    save(left)
    return len(left) < len(entries)


def clean(now=None):
    """Remove expired tokens and return how many there were."""
    now, entries = now or datetime.now(timezone.utc), load()
    left = [entry for entry in entries if datetime.fromisoformat(entry["expires"]) > now]
    save(left)
    return len(entries) - len(left)


def find_user(token, now=None):
    """The user of a valid token, or None."""
    now, wanted, user = now or datetime.now(timezone.utc), fingerprint(token), None
    for entry in load():
        if secrets.compare_digest(entry["hash"], wanted) and datetime.fromisoformat(entry["expires"]) > now:
            user = entry["user"]
    return user


def time_left(entry, now=None):
    left = datetime.fromisoformat(entry["expires"]) - (now or datetime.now(timezone.utc))
    return "expired" if left <= timedelta(0) else "{0} days left".format(left.days)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    new = commands.add_parser("add")
    new.add_argument("user")
    new.add_argument("--days", type=int, default=30)
    commands.add_parser("list")
    commands.add_parser("clean")
    commands.add_parser("revoke").add_argument("id")
    args = parser.parse_args()
    if args.command == "add":
        try:
            token = add(args.user, args.days)
        except ValueError as error:
            parser.error(str(error))
        print("Copy the token now, it is not stored:\n" + token)
    elif args.command == "list":
        for entry in load():
            print("{id}  {user:12} until {expires}  {0}".format(time_left(entry), **entry))
    elif args.command == "clean":
        print("{0} expired tokens removed".format(clean()))
    else:
        print("Revoked" if revoke(args.id) else "No token with this id")


if __name__ == "__main__":
    main()
