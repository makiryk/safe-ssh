import json

import paramiko
import pytest

from safe_ssh import cli, storage
from safe_ssh.client import SafeSSHClient


@pytest.fixture(autouse=True)
def env(monkeypatch, tmp_path):
    monkeypatch.setattr(storage, "CONFIG_PATH", tmp_path / "config.json")
    store = {}
    monkeypatch.setattr(storage.keyring, "set_password", lambda s, k, v: store.__setitem__((s, k), v))
    monkeypatch.setattr(storage.keyring, "get_password", lambda s, k: store.get((s, k)))

    def _del(s, k):
        if (s, k) not in store:
            raise storage.PasswordDeleteError("none")
        del store[(s, k)]
    monkeypatch.setattr(storage.keyring, "delete_password", _del)
    monkeypatch.setattr(
        cli, "_make_client",
        lambda a: SafeSSHClient(a.host, a.user, a.port, a.key,
                                host_key_policy=paramiko.AutoAddPolicy()))
    return store


def run_cli(argv):
    with pytest.raises(SystemExit) as e:
        cli.main(argv)
    return e.value.code


def setup_auth(info):
    storage.save_host_config(info.host, info.username, info.port)
    storage.set_credential(info.host, info.username, info.password)


def test_run_normal(mock_ssh_server, capsys):
    info = mock_ssh_server
    setup_auth(info)
    capsys.readouterr()
    assert run_cli(["run", info.host, "--", "echo", "hello"]) == 0
    assert capsys.readouterr().out == "hello\n"


def test_run_shlex_quotes_preserved(mock_ssh_server, capsys):
    """shlex.join によりスペースを含む引数のクォートが安全に保持されること"""
    info = mock_ssh_server
    setup_auth(info)
    capsys.readouterr()
    assert run_cli(["run", info.host, "--", "echo", "hello world", "foo bar"]) == 0
    assert capsys.readouterr().out == "hello world foo bar\n"


def test_run_exit_code_and_stderr(mock_ssh_server, capsys):
    info = mock_ssh_server
    setup_auth(info)
    capsys.readouterr()
    assert run_cli(["run", info.host, "--", "exit", "3"]) == 3
    assert run_cli(["run", info.host, "--", "stderr", "oops"]) == 0
    assert "oops" in capsys.readouterr().err


def test_run_json(mock_ssh_server, capsys):
    info = mock_ssh_server
    setup_auth(info)
    capsys.readouterr()
    assert run_cli(["run", info.host, "--json", "--", "exit", "2"]) == 2
    d = json.loads(capsys.readouterr().out)
    assert d == {"exit_code": 2, "stdout": "", "stderr": "", "error": None}


def test_run_json_masks_password(mock_ssh_server, capsys):
    info = mock_ssh_server
    setup_auth(info)
    capsys.readouterr()
    run_cli(["run", info.host, "--json", "--", "echo", info.password])
    out = capsys.readouterr().out
    assert info.password not in out


def test_run_connection_failure(mock_ssh_server, capsys):
    info = mock_ssh_server
    assert run_cli(["run", info.host, "-u", info.username, "-p", str(info.port),
                    "--json", "--", "echo", "x"]) != 0
    d = json.loads(capsys.readouterr().out)
    assert d["error"]


def test_run_connection_failure_plain(mock_ssh_server, capsys):
    info = mock_ssh_server
    assert run_cli(["run", info.host, "-u", info.username, "-p", str(info.port),
                    "--", "echo", "x"]) != 0
    assert capsys.readouterr().err


def test_run_no_command(capsys):
    assert run_cli(["run", "h", "-u", "u"]) == 2


def test_auth_set_list_delete(env, capsys, monkeypatch):
    monkeypatch.setattr(cli.getpass, "getpass", lambda p: "s3cret-value")
    assert run_cli(["auth", "set", "example.com", "-u", "bob", "-p", "2222"]) == 0
    assert env[("safe-ssh", "bob@example.com")] == "s3cret-value"
    assert storage.get_host_config("example.com")["port"] == 2222
    capsys.readouterr()
    assert run_cli(["auth", "list"]) == 0
    out = capsys.readouterr().out
    assert "bob@example.com:2222" in out
    assert "s3cret-value" not in out
    assert run_cli(["auth", "delete", "example.com", "-u", "bob"]) == 0
    assert env == {}
    assert run_cli(["auth", "delete", "example.com", "-u", "bob"]) == 1


def test_auth_set_prompts_getpass(env, monkeypatch):
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: "prompted-pw")
    assert run_cli(["auth", "set", "h1", "-u", "alice"]) == 0
    assert env[("safe-ssh", "alice@h1")] == "prompted-pw"


def test_check_success(mock_ssh_server, capsys):
    info = mock_ssh_server
    setup_auth(info)
    capsys.readouterr()
    assert run_cli(["check", info.host]) == 0
    assert "接続成功" in capsys.readouterr().out


def test_check_failure(mock_ssh_server, capsys):
    info = mock_ssh_server
    assert run_cli(["check", info.host, "-u", info.username, "-p", str(info.port)]) == 1
    assert "接続失敗" in capsys.readouterr().err
