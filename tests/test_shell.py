"""shell (PTY 対話) モードと鍵読み込み堅牢化のテスト（モック使用）。"""

import json
import time

import paramiko
import pytest

from safe_ssh import cli, mcp, storage
from safe_ssh.client import ExecResult, SafeSSHClient, load_private_key


@pytest.fixture(autouse=True)
def isolate_config(monkeypatch, tmp_path):
    monkeypatch.setattr(storage, "CONFIG_PATH", tmp_path / "config.json")


class FakeChannel:
    """機器役: 受信したコマンドに対し、エコー + 出力 + プロンプトを返す。"""

    def __init__(self, responses, banner="RTX830 login\r\nRTX830>", silent=False):
        self.responses = responses
        self._buf = banner.encode() if not silent else b""
        self.sent = []
        self.closed = False

    def recv_ready(self):
        return bool(self._buf)

    def recv(self, n):
        data, self._buf = self._buf[:n], self._buf[n:]
        return data

    def exit_status_ready(self):
        return False

    def send(self, data):
        self.sent.append(data)
        cmd = data.strip()
        if cmd in self.responses:
            self._buf += self.responses[cmd].encode()

    def close(self):
        self.closed = True


class FakeParamiko:
    def __init__(self, chan):
        self.chan = chan
        self.shell_args = None

    def invoke_shell(self, **kw):
        self.shell_args = kw
        return self.chan


def shell_client(chan, secret="s3cr3t-pw"):
    c = SafeSSHClient("h", "u", 22, credential_getter=lambda h, u: secret)
    c._client = FakeParamiko(chan)
    return c


def test_exec_shell_strips_echo_and_prompt():
    chan = FakeChannel({"show status": "show status\r\nline1\r\nline2\r\nRTX830>"})
    c = shell_client(chan)
    r = c.exec_shell("show status", timeout=5)
    assert r == ExecResult(0, "line1\nline2\n", "")
    assert chan.sent == ["show status\r\n"]
    assert c._client.shell_args == {"term": "vt100", "width": 120, "height": 24}
    assert chan.closed


def test_exec_shell_masks_secret():
    chan = FakeChannel({"show x": "show x\r\npassword=s3cr3t-pw\r\nRTX830#"})
    r = shell_client(chan).exec_shell("show x", timeout=5)
    assert "s3cr3t-pw" not in r.stdout
    assert "[REDACTED]" in r.stdout


def test_exec_shell_custom_prompt_pattern():
    chan = FakeChannel({"go": "go\r\nout\r\n[admin@box] ~ % "}, banner="[admin@box] ~ % ")
    r = shell_client(chan).exec_shell("go", timeout=5, prompt_pattern=r"\] ~ % $")
    assert r.stdout == "out\n"


def test_exec_shell_ansi_removed():
    chan = FakeChannel({"a": "a\r\n\x1b[1mbold\x1b[0m\r\nRTX830>"})
    assert shell_client(chan).exec_shell("a", timeout=5).stdout == "bold\n"


def test_exec_shell_detects_error_output():
    chan = FakeChannel({"bad": "bad\r\nError: Invalid command\r\nRTX830>"})
    r = shell_client(chan).exec_shell("bad", timeout=5)
    assert r.exit_code == 1
    assert "Invalid command" in r.stderr
    assert "Invalid command" in r.stdout


def test_exec_shell_pager_continues():
    chan = FakeChannel({}, banner="RTX830>")
    orig_send = chan.send

    def send(data):
        orig_send(data)
        if data.strip() == "show log":
            chan._buf += b"show log\r\nA\r\n---more---"
        elif data == " ":
            chan._buf += b"\r\nB\r\nRTX830>"

    chan.send = send
    r = shell_client(chan).exec_shell("show log", timeout=5)
    assert "A" in r.stdout and "B" in r.stdout and "more" not in r.stdout


def test_exec_shell_initial_prompt_timeout():
    chan = FakeChannel({}, silent=True)
    with pytest.raises(TimeoutError):
        shell_client(chan).exec_shell("x", timeout=1)
    assert chan.closed


def test_exec_shell_command_timeout():
    chan = FakeChannel({"hang": "hang\r\npartial output"})
    with pytest.raises(TimeoutError):
        shell_client(chan).exec_shell("hang", timeout=1)


def test_exec_shell_requires_connect():
    with pytest.raises(RuntimeError):
        SafeSSHClient("h", "u").exec_shell("x")


def test_exec_shell_invalid_prompt_pattern():
    with pytest.raises(ValueError):
        shell_client(FakeChannel({})).exec_shell("x", prompt_pattern="(")


# --- 鍵読み込み ---

def _write_key(key, path, fmt_openssh=True):
    key.write_private_key_file(str(path))
    return str(path)


def test_load_private_key_rsa_ed25519_ecdsa(tmp_path):
    rsa = paramiko.RSAKey.generate(2048)
    p = _write_key(rsa, tmp_path / "rsa")
    assert isinstance(load_private_key(p), paramiko.RSAKey)
    ec = paramiko.ECDSAKey.generate()
    p = _write_key(ec, tmp_path / "ec")
    assert isinstance(load_private_key(p), paramiko.ECDSAKey)


def test_load_private_key_openssh_rsa_and_ed25519(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                          serialization.NoEncryption())
    p = tmp_path / "id_rsa"
    p.write_bytes(pem)
    assert isinstance(load_private_key(str(p)), paramiko.RSAKey)

    e = ed25519.Ed25519PrivateKey.generate()
    pem = e.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                          serialization.NoEncryption())
    p = tmp_path / "id_ed"
    p.write_bytes(pem)
    assert isinstance(load_private_key(str(p)), paramiko.Ed25519Key)


def test_load_private_key_passphrase(tmp_path):
    rsa = paramiko.RSAKey.generate(2048)
    p = tmp_path / "enc"
    rsa.write_private_key_file(str(p), password="pp-secret-1")
    assert isinstance(load_private_key(str(p), "pp-secret-1"), paramiko.RSAKey)
    with pytest.raises(paramiko.SSHException) as ei:
        load_private_key(str(p), "wrong")
    assert "wrong" not in str(ei.value)


def test_load_private_key_invalid(tmp_path):
    p = tmp_path / "junk"
    p.write_text("not a key")
    with pytest.raises(paramiko.SSHException):
        load_private_key(str(p))


# --- storage / CLI / MCP ---

def test_storage_shell_mode_roundtrip():
    storage.save_host_config("r", "admin", 22, None, shell_mode=True, prompt_pattern=r"> $")
    cfg = storage.get_host_config("r")
    assert cfg["shell_mode"] is True and cfg["prompt_pattern"] == "> $"
    storage.save_host_config("r2", "admin")
    assert "shell_mode" not in storage.get_host_config("r2")


class FakeShellClient:
    shell_mode = False
    prompt_pattern = None

    def __init__(self):
        self.calls = []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def exec_command(self, cmd, timeout=30):
        self.calls.append(("exec", cmd))
        return ExecResult(0, "exec-out\n", "")

    def exec_shell(self, cmd, timeout=30, prompt_pattern=None):
        self.calls.append(("shell", cmd))
        return ExecResult(0, "shell-out\n", "")


def test_cli_run_shell_flag(monkeypatch, capsys):
    fake = FakeShellClient()
    monkeypatch.setattr(cli, "_make_client", lambda args: fake)
    with pytest.raises(SystemExit) as ei:
        cli.main(["run", "h", "--shell", "--json", "--", "show status"])
    assert ei.value.code == 0
    assert fake.calls == [("shell", "show status")]
    assert json.loads(capsys.readouterr().out)["stdout"] == "shell-out\n"


def test_cli_run_default_uses_exec(monkeypatch):
    fake = FakeShellClient()
    monkeypatch.setattr(cli, "_make_client", lambda args: fake)
    with pytest.raises(SystemExit):
        cli.main(["run", "h", "--", "uptime"])
    assert fake.calls == [("exec", "uptime")]


def test_cli_run_host_config_shell_mode(monkeypatch):
    fake = FakeShellClient()
    fake.shell_mode = True
    monkeypatch.setattr(cli, "_make_client", lambda args: fake)
    with pytest.raises(SystemExit):
        cli.main(["run", "h", "--", "show status"])
    assert fake.calls == [("shell", "show status")]


def test_cli_run_shell_still_blocks_dangerous(monkeypatch, capsys):
    fake = FakeShellClient()
    monkeypatch.setattr(cli, "_make_client", lambda args: fake)
    with pytest.raises(SystemExit) as ei:
        cli.main(["run", "h", "--shell", "--", "rm -rf /"])
    assert ei.value.code == 2
    assert fake.calls == []


def test_cli_auth_set_shell(monkeypatch):
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "pw")
    monkeypatch.setattr(storage, "set_credential", lambda *a: None)
    with pytest.raises(SystemExit) as ei:
        cli.main(["auth", "set", "r", "-u", "admin", "--shell"])
    assert ei.value.code == 0
    assert storage.get_host_config("r")["shell_mode"] is True


def test_mcp_run_command_shell_mode(monkeypatch):
    fake = FakeShellClient()
    monkeypatch.setattr(mcp, "_make_client", lambda host: fake)
    res = mcp._tool_run_command({"host": "h", "command": "show status", "shell_mode": True})
    assert not res["isError"] and "shell-out" in res["content"][0]["text"]
    assert fake.calls == [("shell", "show status")]
    res = mcp._tool_run_command({"host": "h", "command": "rm -rf /", "shell_mode": True})
    assert res["isError"] and "SECURITY BLOCKED" in res["content"][0]["text"]
    assert len(fake.calls) == 1
    props = mcp.TOOLS[0]["inputSchema"]["properties"]
    assert props["shell_mode"]["type"] == "boolean"
