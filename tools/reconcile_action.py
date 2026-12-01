#!/usr/bin/env python3
from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.config import Settings
from app.store import IncidentStore


def main() -> int:
    parser = argparse.ArgumentParser(description="Record a confirmed provider action outcome.")
    parser.add_argument("--db-path", help="SQLite database path. Defaults to the service setting.")
    parser.add_argument("--action-id", type=int, required=True)
    parser.add_argument("--outcome", choices=("succeeded", "failed"), required=True)
    parser.add_argument("--evidence", required=True, help="Non-secret provider activity reference.")
    args = parser.parse_args()

    if not args.evidence.strip():
        parser.error("--evidence must include a provider activity reference")
    db_path = Path(args.db_path or Settings().db_path)
    if not db_path.is_file():
        parser.error("The SQLite database file does not exist")

    store = IncidentStore(str(db_path))
    if not store.reconcile_uncertain_action(args.action_id, args.outcome, args.evidence):
        parser.error("No uncertain action attempt matches that ID")
    print(f"Recorded provider outcome for action {args.action_id}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
