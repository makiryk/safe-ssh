import paramiko
import pytest

from safe_ssh import storage
from safe_ssh.client import ExecResult, SafeSSHClient

ACCEPT = paramiko.AutoAddPolicy()


@pytest.fixture(autouse=True)
def isolate_config(monkeypatch, tmp_path):
    monkeypatch.setattr(storage, "CONFIG_PATH", tmp_path / "config.json")


def make(info, getter, **kw):
    return SafeSSHClient(info.host, info.username, info.port,
                         credential_getter=getter, host_key_policy=ACCEPT, **kw)


def test_password_auth_and_exec(mock_ssh_server):
    info = mock_ssh_server
    with make(info, lambda h, u: info.password) as c:
        r = c.exec_command("echo hello")
        assert r == ExecResult(0, "hello\n", "")
        assert c.exec_command("whoami").stdout.strip() == info.username
        assert c.exec_command("exit 3").exit_code == 3
        assert c.exec_command("stderr oops").stderr == "oops\n"


def test_secret_not_persisted_on_instance(mock_ssh_server):
    info = mock_ssh_server
    with make(info, lambda h, u: info.password) as c:
        c.exec_command("echo x")
        for v in vars(c).values():
            assert v != info.password


def test_output_masking(mock_ssh_server):
    info = mock_ssh_server
    with make(info, lambda h, u: info.password) as c:
        r = c.exec_command(f"echo pw={info.password}")
        assert info.password not in r.stdout
        assert "[REDACTED]" in r.stdout
        r = c.exec_command(f"stderr {info.password}")
        assert info.password not in r.stderr


def test_wrong_password_error_has_no_secret(mock_ssh_server):
    info = mock_ssh_server
    c = make(info, lambda h, u: "wrong-pw-xyz")
    with pytest.raises(RuntimeError) as ei:
        c.connect()
    assert "wrong-pw-xyz" not in str(ei.value)


def test_uses_storage_when_no_getter(mock_ssh_server, monkeypatch):
    info = mock_ssh_server
    monkeypatch.setattr(storage, "get_credential", lambda h, u=None: info.password)
    c = SafeSSHClient(info.host, info.username, info.port, host_key_policy=ACCEPT)
    with c:
        assert c.exec_command("echo ok").stdout == "ok\n"


def test_key_auth(mock_ssh_server, tmp_path):
    info = mock_ssh_server
    path = tmp_path / "id_rsa"
    info.client_key.write_private_key_file(str(path))
    with make(info, lambda h, u: None, key_path=str(path)) as c:
        assert c.exec_command("echo key").stdout == "key\n"


def test_unauthorized_key_rejected(mock_ssh_server, tmp_path):
    info = mock_ssh_server
    path = tmp_path / "other"
    info.other_key.write_private_key_file(str(path))
    with pytest.raises(RuntimeError):
        make(info, lambda h, u: None, key_path=str(path)).connect()


def test_exec_before_connect_and_close(mock_ssh_server):
    c = make(mock_ssh_server, lambda h, u: "x")
    with pytest.raises(RuntimeError):
        c.exec_command("echo a")
    c.close()


def test_unknown_host_rejected_by_default(mock_ssh_server):
    info = mock_ssh_server
    c = SafeSSHClient(info.host, info.username, info.port,
                      credential_getter=lambda h, u: info.password)
    with pytest.raises(RuntimeError):
        c.connect()
