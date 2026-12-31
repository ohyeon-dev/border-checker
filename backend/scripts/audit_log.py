"""Read and check the audit log on the server.

Usage (from the backend folder):

    python scripts/audit_log.py show                     # last 50 entries, all users
    python scripts/audit_log.py show --user alice --limit 100
    python scripts/audit_log.py show --action cloud.s3_apply
    python scripts/audit_log.py verify                   # exit code 1 if the chain is broken

The log is ``data/audit_log.jsonl`` (or ``BORDER_CHECKER_AUDIT_LOG_FILE``).
Through the API a user only sees their own entries; this script shows all.
"""

import argparse
import json
import sys

from _common import configure_output

from app.services import audit_log


def show(args) -> int:
    entries = [
        entry
        for entry in audit_log.read_entries()
        if "_unreadable" not in entry
        and (args.user is None or entry.get("user") == args.user)
        and (args.action is None or entry.get("action") == args.action)
    ]
    for entry in entries[-args.limit:]:
        details = json.dumps(entry.get("details", {}), ensure_ascii=False)
        print(
            f"{entry['seq']:>6}  {entry['time']}  {entry.get('user') or '-':<16} "
            f"{entry['action']:<26} {entry['outcome']:<8} {entry.get('client_ip') or '-':<15} {details}"
        )
    if not entries:
        print("기록이 없습니다.")
    return 0


def verify(_args) -> int:
    path = audit_log.audit_log_file()
    entries = audit_log.read_entries()
    problems = audit_log.verify_chain()
    if problems:
        print(f"변조 흔적 {len(problems)}건 ({path}):")
        for problem in problems:
            print(f"  - {problem}")
        return 1
    print(f"이상 없음: {len(entries)}건, 해시 체인이 처음부터 끝까지 이어집니다 ({path}).")
    return 0


def main(argv=None) -> int:
    configure_output()
    parser = argparse.ArgumentParser(description="Border Checker audit log")
    commands = parser.add_subparsers(dest="command", required=True)
    show_parser = commands.add_parser("show", help="print entries")
    show_parser.add_argument("--user")
    show_parser.add_argument("--action")
    show_parser.add_argument("--limit", type=int, default=50)
    commands.add_parser("verify", help="check the hash chain")
    args = parser.parse_args(argv)
    return show(args) if args.command == "show" else verify(args)


if __name__ == "__main__":
    sys.exit(main())
