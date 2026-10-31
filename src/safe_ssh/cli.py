"""safe-ssh の非対話型 CLI（run / auth / check）。"""

from __future__ import annotations

import argparse
import getpass
import json
import sys

from . import storage
from .client import SafeSSHClient


def _make_client(args) -> SafeSSHClient:
    # テストで差し替え可能にするため関数化（既定は未知ホスト拒否）
    return SafeSSHClient(args.host, args.user, args.port, args.key)


def _add_conn_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("host")
    p.add_argument("-u", "--user")
    p.add_argument("-p", "--port", type=int)
    p.add_argument("-k", "--key")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="safe-ssh")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="リモートコマンドを実行")
    _add_conn_args(run)
    run.add_argument("-t", "--timeout", type=int, default=30)
    run.add_argument("--json", action="store_true", dest="as_json")

    auth = sub.add_parser("auth", help="資格情報の管理")
    asub = auth.add_subparsers(dest="auth_command", required=True)
    aset = asub.add_parser("set")
    _add_conn_args(aset)
    aset.add_argument("--password")
    adel = asub.add_parser("delete")
    adel.add_argument("host")
    adel.add_argument("-u", "--user")
    asub.add_parser("list")

    check = sub.add_parser("check", help="接続テスト")
    _add_conn_args(check)
    return parser


def _cmd_run(args) -> int:
    cmd = args.cmd
    if not cmd:
        parser_error = "実行するコマンドが指定されていません"
        return _run_error(args, parser_error, 2)
    command = " ".join(cmd)
    try:
        with _make_client(args) as client:
            res = client.exec_command(command, timeout=args.timeout)
    except TimeoutError as e:
        return _run_error(args, str(e), 124)
    except (RuntimeError, ValueError, OSError) as e:
        return _run_error(args, str(e), 255)
    if args.as_json:
        print(json.dumps({"exit_code": res.exit_code, "stdout": res.stdout,
                          "stderr": res.stderr, "error": None}, ensure_ascii=False))
    else:
        sys.stdout.write(res.stdout)
        sys.stderr.write(res.stderr)
    return res.exit_code


def _run_error(args, msg: str, code: int) -> int:
    if args.as_json:
        print(json.dumps({"exit_code": code, "stdout": "", "stderr": "",
                          "error": msg}, ensure_ascii=False))
    else:
        print(msg, file=sys.stderr)
    return code


def _cmd_auth(args) -> int:
    if args.auth_command == "set":
        user = args.user
        if not user:
            cfg = storage.get_host_config(args.host) or {}
            user = cfg.get("user")
        if not user:
            print("ユーザー名 (-u) が必要です", file=sys.stderr)
            return 2
        secret = args.password
        if secret is None:
            secret = getpass.getpass("Enter password or passphrase: ")
        storage.save_host_config(args.host, user, args.port or 22, args.key)
        storage.set_credential(args.host, user, secret)
        print(f"保存しました: {user}@{args.host}")
        return 0
    if args.auth_command == "delete":
        user = args.user
        if not user:
            user = (storage.get_host_config(args.host) or {}).get("user")
        if not user:
            print("ユーザー名 (-u) が必要です", file=sys.stderr)
            return 2
        ok = storage.delete_credential(args.host, user)
        print("削除しました" if ok else "資格情報が見つかりません")
        return 0 if ok else 1
    # list
    for h in storage.list_hosts():
        print(f"{h.get('user')}@{h.get('host')}:{h.get('port', 22)}"
              + (f" key={h['key_path']}" if h.get("key_path") else ""))
    return 0


def _cmd_check(args) -> int:
    try:
        with _make_client(args):
            pass
    except (RuntimeError, ValueError, OSError) as e:
        print(f"接続失敗: {e}", file=sys.stderr)
        return 1
    print("接続成功")
    return 0


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    remote_cmd: list[str] = []
    # argparse の REMAINDER はオプションまで飲み込むため、"--" で手動分割する
    if argv and argv[0] == "run" and "--" in argv:
        i = argv.index("--")
        argv, remote_cmd = argv[:i], argv[i + 1:]
    args = build_parser().parse_args(argv)
    if args.command == "run":
        args.cmd = remote_cmd
    handler = {"run": _cmd_run, "auth": _cmd_auth, "check": _cmd_check}[args.command]
    code = handler(args)
    sys.exit(code)


if __name__ == "__main__":
    main()
