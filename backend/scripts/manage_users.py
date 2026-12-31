"""Create, update, remove and list login accounts.

Usage (from the backend folder):

    python scripts/manage_users.py add alice          # asks for the password twice
    python scripts/manage_users.py add alice --password-stdin < password.txt
    python scripts/manage_users.py remove alice
    python scripts/manage_users.py list

``add`` on an existing user replaces the password; tokens issued with the old
password stop working. Accounts are stored in ``data/users.json`` (or the file
named by ``BORDER_CHECKER_USERS_FILE``) as scrypt hashes.
"""

import argparse
import getpass
import sys

from _common import configure_output

from app.services import auth


def read_password(from_stdin: bool) -> str:
    if from_stdin:
        return sys.stdin.readline().rstrip("\r\n")
    first = getpass.getpass("비밀번호: ")
    second = getpass.getpass("비밀번호 확인: ")
    if first != second:
        raise ValueError("두 비밀번호가 다릅니다.")
    return first


def main(argv=None) -> int:
    configure_output()
    parser = argparse.ArgumentParser(description="Border Checker login accounts")
    commands = parser.add_subparsers(dest="command", required=True)
    add = commands.add_parser("add", help="create a user or replace the password")
    add.add_argument("username")
    add.add_argument("--password-stdin", action="store_true", help="read the password from stdin")
    remove = commands.add_parser("remove", help="delete a user")
    remove.add_argument("username")
    commands.add_parser("list", help="list users")
    args = parser.parse_args(argv)

    try:
        if args.command == "add":
            username = auth.validate_username(args.username.strip().lower())
            existed = username in auth.list_users()
            auth.set_user(username, read_password(args.password_stdin))
            print(f"{'비밀번호를 바꿨습니다' if existed else '계정을 만들었습니다'}: {username} ({auth.users_file()})")
        elif args.command == "remove":
            removed = auth.remove_user(args.username.strip().lower())
            print("삭제했습니다." if removed else "그런 계정이 없습니다.")
            return 0 if removed else 1
        else:
            for username in auth.list_users():
                print(username)
    except ValueError as error:
        print(f"오류: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
