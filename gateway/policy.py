import argparse
import hashlib
import os
import json
import sqlite3
import time
import uuid
from contextlib import closing, contextmanager

OPERATIONS = ("list", "search", "read", "create", "edit", "move", "delete", "restore")
OWNER = os.environ["OIDC_SUBJECT"]
if not OWNER.strip():
    raise ValueError("Set OIDC_SUBJECT to the vault owner’s exact subject claim")


@contextmanager
def database():
    with closing(sqlite3.connect("/state/policy.sqlite", timeout=10)) as db, db:
        db.row_factory = sqlite3.Row
        db.executescript("""
            CREATE TABLE IF NOT EXISTS rules (
                person TEXT, client TEXT, operation TEXT, mode TEXT,
                PRIMARY KEY (person,client,operation));
            CREATE TABLE IF NOT EXISTS requests (
                id TEXT PRIMARY KEY, person TEXT, client TEXT, operation TEXT,
                arguments TEXT, fingerprint TEXT, status TEXT, expires INTEGER);
            CREATE TABLE IF NOT EXISTS clients (
                person TEXT, client TEXT, PRIMARY KEY (person,client));
        """)
        yield db


def mode_for(db, person, client, operation):
    row = db.execute("""SELECT mode FROM rules WHERE person=? AND client IN (?, '*')
                     AND operation=? ORDER BY (client=?) DESC LIMIT 1""",
                     (person, client, operation, client)).fetchone()
    return row["mode"] if row else "deny"


def authorize(person, client, operation, arguments):
    if person != OWNER or not client or operation not in OPERATIONS:
        raise PermissionError("Access denied")
    encoded = json.dumps(arguments, ensure_ascii=False, sort_keys=True)
    signature = hashlib.sha256(encoded.encode()).hexdigest()
    now = int(time.time())
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("INSERT OR IGNORE INTO clients VALUES (?,?)", (person, client))
        mode = mode_for(db, person, client, operation)
        if mode == "allow":
            return
        if mode != "ask":
            raise PermissionError("Denied by your rule for this operation")
        db.execute("DELETE FROM requests WHERE expires < ?", (now,))
        row = db.execute("""SELECT id,status FROM requests WHERE
                         person=? AND client=? AND operation=? AND fingerprint=?""",
                         (person, client, operation, signature)).fetchone()
        if row and row["status"] == "approved":
            db.execute("DELETE FROM requests WHERE id=?", (row["id"],))
            return
        if row and row["status"] == "declined":
            message = "The owner declined this request"
        else:
            ticket = row["id"] if row else uuid.uuid4().hex
            if not row:
                db.execute("INSERT INTO requests VALUES (?,?,?,?,?,?,?,?)",
                           (ticket, person, client, operation, encoded, signature, "pending", now + 600))
            message = f"Owner approval required for {ticket}. Retry the identical call after approval."
    raise PermissionError(message)


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="cmd", required=True)
    commands.add_parser("clients")
    commands.add_parser("pending")
    rule = commands.add_parser("set")
    rule.add_argument("client")
    rule.add_argument("operation", choices=OPERATIONS)
    rule.add_argument("mode", choices=("allow", "ask", "deny"))
    for action in ("approve", "decline"):
        commands.add_parser(action).add_argument("id")
    args = parser.parse_args()
    with database() as db:
        if args.cmd == "set":
            db.execute("INSERT OR REPLACE INTO rules VALUES (?,?,?,?)", (OWNER, args.client, args.operation, args.mode))
            db.execute("DELETE FROM requests WHERE person=? AND (client=? OR ?='*') AND operation=?",
                       (OWNER, args.client, args.client, args.operation))
        elif args.cmd in ("approve", "decline"):
            status = "approved" if args.cmd == "approve" else "declined"
            if not db.execute("UPDATE requests SET status=? WHERE id=? AND status='pending' AND expires>=?",
                              (status, args.id, int(time.time()))).rowcount:
                parser.error("No live pending request with this ID")
        else:
            query = "SELECT * FROM clients" if args.cmd == "clients" else (
                "SELECT id,person,client,operation,arguments,status FROM requests WHERE expires>=unixepoch()")
            for row in db.execute(query):
                print(json.dumps(dict(row), ensure_ascii=False))


if __name__ == "__main__":
    main()
