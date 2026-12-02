#!/usr/bin/env python3
"""Break-glass console access for an operator with shell access to the stack.

    admin_access.py status       [username]   why can't this account sign in?
    admin_access.py unlock       [username]   clear the failed-login lockout
    admin_access.py set-password [username]   new password (read from ADMIN_NEW_PASSWORD)

Runs inside the API container, where DATABASE_URL and the API code already are;
``bash sandbox/run_sandbox.sh admin ...`` pipes this file in over stdin, so it
works on an image built before this script existed.

It goes through the same repository the login endpoint uses, so the change is
written to the tamper-evident audit chain (actor ``operator-cli``), the new
password must pass the password policy and the re-use history, and nothing is
deleted: the per-source failure count is derived from audit rows, which stay.
"""

from __future__ import annotations

import os
import sys
from datetime import datetime, timedelta, timezone

ACTOR = "operator-cli"


def _session():
    from db.connection.session import SessionLocal, configure_session

    configure_session()
    return SessionLocal()


def _aware(value: datetime | None) -> datetime | None:
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def _settings():
    from api.config.settings import get_settings

    return get_settings()


def status(db, repo, username: str) -> int:
    from sqlalchemy import func, select
    from db.models.user import AuditLog

    settings = _settings()
    now = datetime.now(timezone.utc)
    user = repo.get_by_username(username)
    if user is None:
        print(f"no user '{username}' in the database.")
        print("  The admin account is created from ADMIN_USERNAME / ADMIN_PASSWORD the first")
        print("  time someone signs in with them; until then those .env values are the login.")
        return 1
    locked_until = _aware(user.locked_until)
    locked = locked_until is not None and locked_until > now
    print(f"user            {user.username}")
    print(f"active          {bool(user.is_active) and user.deleted_at is None}")
    if locked:
        mins = int((locked_until - now).total_seconds() // 60) + 1
        print(f"locked          YES, for about {mins} more min (until {locked_until:%H:%M:%S} UTC)")
    else:
        print("locked          no")
    print(f"failed logins   {user.failed_attempts or 0} of {settings.LOGIN_MAX_FAILURES} "
          f"(a lock lasts {settings.LOGIN_LOCKOUT_SECONDS // 60} min)")
    print(f"mfa             {'on' if user.mfa_enabled else 'off'}")

    window = int(getattr(settings, "LOGIN_SOURCE_WINDOW_SECONDS", 900))
    limit = int(getattr(settings, "LOGIN_SOURCE_MAX_FAILURES", 20))
    since = now - timedelta(seconds=window)
    rows = db.execute(
        select(AuditLog.ip_address, func.count())
        .where(AuditLog.action == "auth.login",
               AuditLog.outcome.in_(("FAILURE", "LOCKED")),
               AuditLog.created_at >= since)
        .group_by(AuditLog.ip_address)
    ).all()
    if rows:
        print(f"\nfailed / refused sign-ins per source, last {window // 60} min "
              f"(a source is refused at {limit}; this clears on its own):")
        for ip, count in sorted(rows, key=lambda r: -r[1]):
            flag = "   <- refused until it ages out" if count >= limit else ""
            print(f"  {ip or '-':<18} {count}{flag}")

    recent = db.execute(
        select(AuditLog.created_at, AuditLog.ip_address, AuditLog.outcome, AuditLog.detail)
        .where(AuditLog.action == "auth.login", AuditLog.actor == username)
        .order_by(AuditLog.created_at.desc()).limit(10)
    ).all()
    if recent:
        print(f"\nlast sign-in attempts for '{username}':")
        for at, ip, outcome, detail in recent:
            at = _aware(at)
            print(f"  {at:%Y-%m-%d %H:%M:%S}  {ip or '-':<16} {outcome:<8} {detail or ''}")
        print("  (10.210.0.x addresses are the sandbox bank servers' Cryptava agents)")
    return 0


def unlock(db, repo, username: str) -> int:
    user = repo.get_by_username(username)
    if user is None:
        print(f"no user '{username}' in the database", file=sys.stderr)
        return 1
    was = _aware(user.locked_until)
    user.failed_attempts = 0
    user.locked_until = None
    db.flush()
    repo.audit(ACTOR, "auth.unlock", target_type="user", target_id=username,
               detail={"was_locked_until": was.isoformat() if was else None})
    db.commit()
    print(f"'{username}' unlocked (failed-login count reset).")
    return 0


def set_password(db, repo, username: str) -> int:
    from api.security.passwords import (
        hash_password, password_policy_errors, password_reused, verify_password,
    )

    password = os.environ.get("ADMIN_NEW_PASSWORD", "")
    if not password:
        print("set ADMIN_NEW_PASSWORD (run_sandbox.sh prompts for it)", file=sys.stderr)
        return 2
    user = repo.get_by_username(username)
    if user is None:
        print(f"no user '{username}' in the database", file=sys.stderr)
        return 1
    errors = password_policy_errors(password, username=username, email=user.email)
    if verify_password(password, user.password_hash) or password_reused(
            password, repo.password_history_of(user)):
        errors.append("password was used recently for this account; choose a new one")
    if errors:
        print("password not accepted:", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 2
    repo.set_password(username, hash_password(password))   # also clears the lockout
    repo.audit(ACTOR, "auth.password_reset", target_type="user", target_id=username,
               detail="break-glass reset from the operator shell")
    db.commit()
    print(f"password for '{username}' changed and the account unlocked.")
    return 0


def main(argv: list[str]) -> int:
    commands = {"status": status, "unlock": unlock, "set-password": set_password}
    if len(argv) < 2 or argv[1] not in commands:
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    username = argv[2] if len(argv) > 2 else (os.environ.get("ADMIN_USERNAME") or "admin")
    from db.repositories.user_repository import UserRepository

    db = _session()
    try:
        return commands[argv[1]](db, UserRepository(db), username)
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
