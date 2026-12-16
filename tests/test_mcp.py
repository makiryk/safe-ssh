import io
import json

import paramiko
import pytest

from safe_ssh import cli, mcp, storage
from safe_ssh.client import SafeSSHClient


@pytest.fixture(autouse=True)
def env(monkeypatch, tmp_path):
    monkeypatch.setattr(storage, "CONFIG_PATH", tmp_path / "config.json")
    store = {}
    monkeypatch.setattr(storage.keyring, "set_password", lambda s, k, v: store.__setitem__((s, k), v))
    monkeypatch.setattr(storage.keyring, "get_password", lambda s, k: store.get((s, k)))
    monkeypatch.setattr(
        mcp, "_make_client",
        lambda host: SafeSSHClient(host, host_key_policy=paramiko.AutoAddPolicy()))
    return store


def rpc(*requests):
    stdin = io.StringIO("".join(json.dumps(r) + "\n" for r in requests))
    stdout = io.StringIO()
    mcp.run_mcp_server(stdin, stdout)
    return [json.loads(line) for line in stdout.getvalue().splitlines()]


def call(name, arguments=None, id_=1):
    return rpc({"jsonrpc": "2.0", "id": id_, "method": "tools/call",
                "params": {"name": name, "arguments": arguments or {}}})[0]["result"]


def setup_auth(info):
    storage.save_host_config(info.host, info.username, info.port)
    storage.set_credential(info.host, info.username, info.password)


def test_initialize():
    out = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
              {"jsonrpc": "2.0", "method": "notifications/initialized"})
    assert len(out) == 1  # 通知には応答しない
    r = out[0]["result"]
    assert r["protocolVersion"] == "2024-11-05"
    assert r["capabilities"] == {"tools": {}}
    assert r["serverInfo"] == {"name": "safe-ssh", "version": "0.1.0"}


def test_tools_list_schema():
    tools = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})[0]["result"]["tools"]
    by = {t["name"]: t for t in tools}
    assert set(by) == {"run_command", "check_connection", "list_hosts"}
    rc = by["run_command"]["inputSchema"]
    assert rc["required"] == ["host", "command"]
    assert rc["properties"]["timeout"]["type"] == "integer"
    assert rc["properties"]["danger_force"]["type"] == "boolean"
    assert by["check_connection"]["inputSchema"]["required"] == ["host"]
    assert by["list_hosts"]["inputSchema"]["properties"] == {}


def test_unknown_method_and_parse_error():
    assert rpc({"jsonrpc": "2.0", "id": 3, "method": "foo/bar"})[0]["error"]["code"] == -32601
    stdout = io.StringIO()
    mcp.run_mcp_server(io.StringIO("{bad\n"), stdout)
    assert json.loads(stdout.getvalue())["error"]["code"] == -32700


def test_list_hosts(mock_ssh_server):
    setup_auth(mock_ssh_server)
    r = call("list_hosts")
    assert r["isError"] is False
    text = r["content"][0]["text"]
    hosts = json.loads(text)
    assert hosts[0]["host"] == mock_ssh_server.host
    assert mock_ssh_server.password not in text


def test_run_command_ok(mock_ssh_server):
    setup_auth(mock_ssh_server)
    r = call("run_command", {"host": mock_ssh_server.host, "command": "echo hello"})
    assert r["isError"] is False
    text = r["content"][0]["text"]
    assert "exit_code: 0" in text and "hello" in text


def test_run_command_blocked(monkeypatch):
    def boom(host):
        raise AssertionError("接続してはならない")
    monkeypatch.setattr(mcp, "_make_client", boom)
    r = call("run_command", {"host": "h", "command": "rm -rf /"})
    assert r["isError"] is True
    assert "SECURITY BLOCKED" in r["content"][0]["text"]


def test_check_connection_success_and_failure(mock_ssh_server):
    setup_auth(mock_ssh_server)
    ok = call("check_connection", {"host": mock_ssh_server.host})
    assert ok["isError"] is False and "接続成功" in ok["content"][0]["text"]
    storage.set_credential(mock_ssh_server.host, mock_ssh_server.username, "wrong-password")
    ng = call("check_connection", {"host": mock_ssh_server.host})
    assert ng["isError"] is True and "接続失敗" in ng["content"][0]["text"]
    assert "wrong-password" not in ng["content"][0]["text"]


def test_cli_mcp_subcommand(monkeypatch):
    called = []
    monkeypatch.setattr(mcp, "run_mcp_server", lambda: called.append(1))
    with pytest.raises(SystemExit) as e:
        cli.main(["mcp"])
    assert e.value.code == 0 and called


def test_danger_force_needs_permission(mock_ssh_server):
    info = mock_ssh_server
    setup_auth(info)
    args = {"host": info.host, "command": "reboot", "danger_force": True}
    r = call("run_command", args)
    assert r["isError"] and "許可されていません" in r["content"][0]["text"]
    storage.set_danger_allowed(info.host, True)
    r = call("run_command", args)
    assert "SECURITY BLOCKED" not in r["content"][0]["text"]
    # 許可したホストでも、指定しなければ止まる
    r = call("run_command", {"host": info.host, "command": "reboot"})
    assert r["isError"] and "danger" not in r["content"][0]["text"].lower()
