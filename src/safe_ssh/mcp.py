"""safe-ssh の MCP (Model Context Protocol) stdio サーバー。

stdin から 1 行 1 件の JSON-RPC 2.0 リクエストを読み、stdout に 1 行 1 件で応答する。
資格情報は OS セキュアストレージから内部解決され、AI には露出しない。
"""

from __future__ import annotations

import json
import sys

from . import storage
from .client import SafeSSHClient
from .policy import blocked_message

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "safe-ssh", "version": "0.1.0"}

TOOLS = [
    {
        "name": "run_command",
        "description": "リモートホスト上でコマンドを実行する。認証情報はOSセキュアストレージから内部解決され、出力は自動マスキングされる。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "登録済みホスト名"},
                "command": {"type": "string", "description": "実行するコマンド"},
                "timeout": {"type": "integer", "default": 30, "description": "タイムアウト秒"},
                "shell_mode": {"type": "boolean", "default": False,
                               "description": "対話 shell (PTY) モードで実行する（exec 非対応のネットワーク機器向け）"},
                "elevate": {"type": "boolean", "default": False,
                            "description": "登録済みの昇格用パスワードで管理者に昇格してから実行する"
                                           "（ネットワーク機器の設定変更用。shell モードで動く）。"
                                           "昇格に失敗したらコマンドは実行しない。"
                                           "command に改行があれば 1 行ずつ順に実行する"},
                "danger_force": {"type": "boolean", "default": False,
                                 "description": "危険コマンドの検査を外す。ユーザーが許可したホストでだけ効く。"
                                                "ユーザーが明示的に頼んだときだけ使う"},
            },
            "required": ["host", "command"],
        },
    },
    {
        "name": "check_connection",
        "description": "指定ホストへのSSH接続可否をテストする。",
        "inputSchema": {
            "type": "object",
            "properties": {"host": {"type": "string", "description": "登録済みホスト名"}},
            "required": ["host"],
        },
    },
    {
        "name": "list_hosts",
        "description": "登録済みのホスト一覧を取得する（パスワードは含まれない）。"
                       "elevate_registered は昇格用パスワードの登録の有無。",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _make_client(host: str) -> SafeSSHClient:
    # テストで差し替え可能にするため関数化（既定は未知ホスト拒否）
    return SafeSSHClient(host)


def _result(text: str, is_error: bool = False) -> dict:
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def _tool_run_command(args: dict) -> dict:
    host, command = args.get("host"), args.get("command")
    if not isinstance(host, str) or not host or not isinstance(command, str) or not command:
        return _result("host と command (string) は必須です", True)
    timeout = args.get("timeout", 30)
    if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
        return _result("timeout は正の整数で指定してください", True)
    blocked = blocked_message(command, args.get("danger_force") is True,
                              storage.is_danger_allowed(host))
    if blocked:
        return _result(blocked, True)
    try:
        with _make_client(host) as client:
            if args.get("elevate") is True:
                res = client.exec_shell(command, timeout=timeout,
                                        prompt_pattern=client.prompt_pattern, elevate=True)
            elif args.get("shell_mode") is True or client.shell_mode:
                res = client.exec_shell(command, timeout=timeout,
                                        prompt_pattern=client.prompt_pattern)
            else:
                res = client.exec_command(command, timeout=timeout)
    except Exception as e:
        return _result(f"実行失敗: {e}", True)
    text = f"exit_code: {res.exit_code}\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}"
    return _result(text, False)


def _tool_check_connection(args: dict) -> dict:
    host = args.get("host")
    if not isinstance(host, str) or not host:
        return _result("host (string) は必須です", True)
    try:
        with _make_client(host):
            pass
    except Exception as e:
        return _result(f"接続失敗: {e}", True)
    return _result("接続成功")


def _tool_list_hosts(args: dict) -> dict:
    hosts = []
    for h in storage.list_hosts():
        entry = {k: v for k, v in h.items() if k not in ("password", "secret")}
        # 昇格は登録の有無と昇格コマンドだけを出す（値は keyring にだけある）
        entry["elevate_registered"] = storage.has_elevate(h)
        hosts.append(entry)
    return _result(json.dumps(hosts, ensure_ascii=False, indent=2))


_HANDLERS = {
    "run_command": _tool_run_command,
    "check_connection": _tool_check_connection,
    "list_hosts": _tool_list_hosts,
}


def _error(req_id, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def handle_request(req) -> dict | None:
    """1 件のリクエストを処理する。通知（id なし）の場合は None。"""
    if not isinstance(req, dict) or not isinstance(req.get("method"), str):
        return _error(req.get("id") if isinstance(req, dict) else None, -32600, "Invalid Request")
    method = req["method"]
    is_notification = "id" not in req
    req_id = req.get("id")
    params = req.get("params") or {}
    if method == "initialize":
        result = {"protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {}},
                  "serverInfo": SERVER_INFO}
    elif method.startswith("notifications/"):
        return None
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        if not isinstance(params, dict):
            return _error(req_id, -32602, "Invalid params")
        handler = _HANDLERS.get(params.get("name"))
        if handler is None:
            return _error(req_id, -32602, f"Unknown tool: {params.get('name')}")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return _error(req_id, -32602, "arguments must be an object")
        try:
            result = handler(arguments)
        except Exception as e:
            result = _result(f"内部エラー: {e}", True)
    else:
        if is_notification:
            return None
        return _error(req_id, -32601, f"Method not found: {method}")
    if is_notification:
        return None
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def run_mcp_server(stdin=None, stdout=None) -> None:
    if stdin is None and hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8")  # JSON-RPC は UTF-8
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            resp = _error(None, -32700, "Parse error")
        else:
            resp = handle_request(req)
        if resp is not None:
            stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            stdout.flush()
