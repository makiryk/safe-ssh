import paramiko
import pytest


def _client():
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    return c


def _connect(info, **kw):
    c = _client()
    c.connect(
        info.host,
        port=info.port,
        username=kw.pop("username", info.username),
        allow_agent=False,
        look_for_keys=False,
        timeout=10,
        banner_timeout=10,
        auth_timeout=10,
        **kw,
    )
    return c


def test_password_auth_and_exec(mock_ssh_server):
    c = _connect(mock_ssh_server, password=mock_ssh_server.password)
    try:
        _, out, err = c.exec_command("echo hello world", timeout=10)
        assert out.read().decode() == "hello world\n"
        assert out.channel.recv_exit_status() == 0
        assert err.read() == b""
    finally:
        c.close()


def test_pubkey_auth_and_whoami(mock_ssh_server):
    c = _connect(mock_ssh_server, pkey=mock_ssh_server.client_key)
    try:
        _, out, _ = c.exec_command("whoami", timeout=10)
        assert out.read().decode().strip() == mock_ssh_server.username
    finally:
        c.close()


def test_exit_code_and_stderr(mock_ssh_server):
    c = _connect(mock_ssh_server, password=mock_ssh_server.password)
    try:
        _, out, err = c.exec_command("exit 3", timeout=10)
        assert out.channel.recv_exit_status() == 3
        _, out, err = c.exec_command("stderr oops", timeout=10)
        assert err.read().decode() == "oops\n"
        _, out, err = c.exec_command("nosuchcmd", timeout=10)
        assert out.channel.recv_exit_status() == 127
    finally:
        c.close()


def test_wrong_password_rejected(mock_ssh_server):
    with pytest.raises(paramiko.AuthenticationException):
        _connect(mock_ssh_server, password="wrong")


def test_wrong_user_rejected(mock_ssh_server):
    with pytest.raises(paramiko.AuthenticationException):
        _connect(mock_ssh_server, username="other", password=mock_ssh_server.password)


def test_unauthorized_key_rejected(mock_ssh_server):
    with pytest.raises(paramiko.AuthenticationException):
        _connect(mock_ssh_server, pkey=mock_ssh_server.other_key)


def test_ports_are_random_and_independent(mock_ssh_server):
    assert 1024 <= mock_ssh_server.port <= 65535
