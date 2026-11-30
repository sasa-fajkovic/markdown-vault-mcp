import argparse
import fcntl
import hashlib
import json
import os
import sqlite3
import time
import uuid
from contextlib import closing, contextmanager
from contextvars import ContextVar
from pathlib import Path

import paging
from refusals import refuse

DATABASE_PATH = Path("/state/policy.sqlite")
call_record = ContextVar("call_record")
OPERATIONS = ("list", "search", "read", "create", "edit", "move", "delete", "restore")
RULE_OPERATIONS = (*OPERATIONS, "instructions")
APPROVAL_SECONDS = 600
AUTH_MODE = os.getenv("MCP_AUTH_MODE") or ("oidc" if os.getenv("OIDC_ID") else "local")
if AUTH_MODE not in {"local", "oidc", "migration"}:
    raise ValueError(f"Set MCP_AUTH_MODE to local, oidc or migration, not {AUTH_MODE!r}")
subject = os.getenv("OIDC_SUBJECT")
local_owner = os.getenv("VAULT_OWNER")
if AUTH_MODE in {"migration", "local"} and subject and local_owner and subject != local_owner:
    raise ValueError("Set VAULT_OWNER to the existing OIDC_SUBJECT to preserve grants and operation policy")
OWNER = (subject or local_owner) if AUTH_MODE == "local" else subject
if not OWNER or not OWNER.strip():
    raise ValueError("Configure VAULT_OWNER for local authentication or OIDC_SUBJECT for external authentication")


def record(**fields):
    current = call_record.get(None)
    if current is not None:
        current.update(fields)


def migrate_requests(db):
    if db.execute("PRAGMA user_version").fetchone()[0] >= 2:
        return
    lock_path = DATABASE_PATH.with_suffix(".migration")
    with os.fdopen(os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600), "wb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if db.execute("PRAGMA user_version").fetchone()[0] >= 2:
            return
        if db.execute("PRAGMA journal_mode=DELETE").fetchone()[0] != "delete":
            raise sqlite3.OperationalError("Cannot change policy journal mode for approval migration")
        db.executescript("""
            BEGIN IMMEDIATE;
            UPDATE requests SET arguments=json_remove(arguments, '$.content')
            WHERE json_type(arguments, '$.content') IS NOT NULL;
            COMMIT;
        """)
        db.execute("VACUUM")
        db.execute("PRAGMA user_version=2")


@contextmanager
def database():
    with closing(sqlite3.connect(DATABASE_PATH, timeout=10)) as db, db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA secure_delete=ON")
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
        migrate_requests(db)
        yield db


def rule_for(db, person, client, operation):
    row = db.execute("""SELECT mode FROM rules WHERE person=? AND client IN (?, '*')
                     AND operation=? ORDER BY (client=?) DESC LIMIT 1""",
                     (person, client, operation, client)).fetchone()
    return row["mode"] if row else None


def mode_for(db, person, client, operation):
    return rule_for(db, person, client, operation) or "deny"


def authorize(person, client, operation, arguments, *, instructions=False):
    if person != OWNER or not client or operation not in OPERATIONS:
        raise refuse("access_denied", "Access denied", PermissionError)
    bound_arguments = {**arguments, "instructions": True} if instructions else arguments
    encoded = json.dumps(bound_arguments, ensure_ascii=False, sort_keys=True)
    signature = hashlib.sha256(encoded.encode()).hexdigest()
    now = int(time.time())
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("INSERT OR IGNORE INTO clients VALUES (?,?)", (person, client))
        mode = mode_for(db, person, client, operation)
        if instructions:
            instruction_mode = mode_for(db, person, client, "instructions")
            mode = max((mode, instruction_mode), key=("allow", "ask", "deny").index)
        if mode == "allow":
            db.execute("DELETE FROM requests WHERE expires < ?", (now,))
            record(decision="allow")
            return
        if mode != "ask":
            governing = (operation, "instructions") if instructions else (operation,)
            rules = [rule_for(db, person, client, name) for name in governing]
            if "deny" in rules or None not in rules:
                record(decision="deny")
                raise refuse("denied", "Denied by your rule for this operation", PermissionError)
            ungranted = governing[rules.index(None)]
            record(decision="no_rule")
            raise refuse("no_rule", f"The owner has not granted the {ungranted} operation to this agent. No rule is "
                         "configured for this operation, so ask the owner to add one.", PermissionError)
        db.execute("DELETE FROM requests WHERE expires < ?", (now,))
        row = db.execute("""SELECT id,status FROM requests WHERE
                         person=? AND client=? AND operation=? AND fingerprint=?""",
                         (person, client, operation, signature)).fetchone()
        if row and row["status"] == "approved":
            db.execute("DELETE FROM requests WHERE id=?", (row["id"],))
            record(decision="ask_approved", request=row["id"])
            return
        if row and row["status"] == "declined":
            record(decision="ask_declined", request=row["id"])
            refusal = refuse("approval_declined", "The owner declined this request", PermissionError)
        else:
            ticket = row["id"] if row else uuid.uuid4().hex
            record(decision="ask_pending", request=ticket)
            if not row:
                summary = bound_arguments.copy()
                if "content" in summary:
                    content = summary.pop("content").encode()
                    summary["content_bytes"] = len(content)
                    summary["content_sha256"] = hashlib.sha256(content).hexdigest()
                if isinstance(summary.get("cursor"), str):
                    summary["cursor"] = paging.position(summary["cursor"])
                db.execute("INSERT INTO requests VALUES (?,?,?,?,?,?,?,?)",
                           (ticket, person, client, operation, json.dumps(summary), signature, "pending",
                            now + APPROVAL_SECONDS))
            refusal = refuse("approval_required", f"Owner approval required for {ticket}. Retry the identical call "
                             "after approval.", PermissionError)
    raise refusal


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="cmd", required=True)
    commands.add_parser("clients")
    commands.add_parser("pending")
    for command in ("purge-trash", "purge-edits"):
        purge = commands.add_parser(command)
        purge.add_argument("--older-than-days", type=int, required=True)
        purge.add_argument("--apply", action="store_true")
        if command == "purge-edits":
            purge.add_argument("--allow-recent", action="store_true")
    rule = commands.add_parser("set")
    rule.add_argument("client")
    rule.add_argument("operation", choices=RULE_OPERATIONS)
    rule.add_argument("mode", choices=("allow", "ask", "deny"))
    for action in ("approve", "decline"):
        commands.add_parser(action).add_argument("id")
    args = parser.parse_args()
    if args.cmd in ("purge-trash", "purge-edits"):
        if args.cmd == "purge-trash" and args.older_than_days < 1:
            parser.error("Trash retention must be at least one day")
        import files
        try:
            if args.cmd == "purge-trash":
                count = files.purge_trash(args.older_than_days, args.apply)
            else:
                count = files.purge_edits(args.older_than_days, args.apply, args.allow_recent)
        except (OSError, ValueError) as error:
            parser.error(str(error))
        print(json.dumps({"purged" if args.apply else "eligible": count}))
        return
    with database() as db:
        db.execute("DELETE FROM requests WHERE expires < unixepoch()")
        if args.cmd == "set":
            db.execute("INSERT OR REPLACE INTO rules VALUES (?,?,?,?)", (OWNER, args.client, args.operation, args.mode))
            db.execute("DELETE FROM requests WHERE person=? AND (client=? OR ?='*') AND operation=?",
                       (OWNER, args.client, args.client, args.operation))
            if args.operation == "instructions":
                db.execute("""DELETE FROM requests WHERE person=? AND (client=? OR ?='*')
                              AND json_extract(arguments, '$.instructions')=1""", (OWNER, args.client, args.client))
        elif args.cmd in ("approve", "decline"):
            status = "approved" if args.cmd == "approve" else "declined"
            now = int(time.time())
            if not db.execute("""UPDATE requests SET status=?, expires=?
                              WHERE id=? AND status='pending' AND expires>=?""",
                              (status, now + APPROVAL_SECONDS, args.id, now)).rowcount:
                parser.error("No live pending request with this ID")
        else:
            query = "SELECT * FROM clients" if args.cmd == "clients" else (
                "SELECT id,person,client,operation,arguments,status FROM requests WHERE expires>=unixepoch()")
            for row in db.execute(query):
                print(json.dumps(dict(row), ensure_ascii=False))


if __name__ == "__main__":
    main()
