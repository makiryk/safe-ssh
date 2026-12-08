"""管理者への昇格（ネットワーク機器の administrator 等）のテスト（PTY を模したモック）。"""

import json

import pytest

from safe_ssh import cli, mcp, storage
from safe_ssh.client import ElevationError, ExecResult, SafeSSHClient

ADMIN_PW = "adm1n-Pa55-xyz"
LOGIN_PW = "login-pw-123"


@pytest.fixture(autouse=True)
def env(monkeypatch, tmp_path):
    monkeypatch.setattr(storage, "CONFIG_PATH", tmp_path / "config.json")
    store = {}
    monkeypatch.setattr(storage.keyring, "set_password",
                        lambda s, k, v: store.__setitem__((s, k), v))
    monkeypatch.setattr(storage.keyring, "get_password", lambda s, k: store.get((s, k)))

    def _del(s, k):
        if (s, k) not in store:
            raise storage.PasswordDeleteError("none")
        del store[(s, k)]
    monkeypatch.setattr(storage.keyring, "delete_password", _del)
    return store


class RouterChannel:
    """Yamaha RTX 風の機器役。administrator でパスワードを求め、正しければ # になる。"""

    def __init__(self, password=ADMIN_PW, need_password=True, wrong_msg="パスワードが間違っています",
                 reprompt=False, responses=None):
        self.password = password
        self.need_password = need_password
        self.wrong_msg = wrong_msg
        self.reprompt = reprompt
        self.responses = responses or {}
        self.admin = False
        self.awaiting_pw = False
        self._buf = b"RTX830 login\r\n\r\nRTX830> "
        self.sent = []
        self.closed = False

    @property
    def prompt(self):
        return "RTX830# " if self.admin else "RTX830> "

    def recv_ready(self):
        return bool(self._buf)

    def recv(self, n):
        data, self._buf = self._buf[:n], self._buf[n:]
        return data

    def exit_status_ready(self):
        return False

    def _out(self, text):
        self._buf += text.encode()

    def send(self, data):
        self.sent.append(data)
        line = data.strip()
        if self.awaiting_pw:
            # パスワードはエコーしない
            self.awaiting_pw = False
            if line == self.password:
                self.admin = True
                self._out("\r\n" + self.prompt)
            elif self.reprompt:
                self.awaiting_pw = True
                self._out("\r\nPassword: ")
            else:
                self._out(f"\r\n{self.wrong_msg}\r\n" + self.prompt)
            return
        self._out(line + "\r\n")  # エコー
        if line == "administrator":
            if self.need_password:
                if data.endswith("\r\n"):
                    # 実機と同じく、残った "\n" を空のパスワードとして読む
                    self._out(f"Password: \r\n{self.wrong_msg}\r\n" + self.prompt)
                    return
                self.awaiting_pw = True
                self._out("Password: ")
            else:
                self.admin = True
                self._out(self.prompt)
            return
        if line in self.responses:
            resp = self.responses[line]
            if callable(resp):
                resp = resp(self)
            self._out(resp)
        self._out(self.prompt)

    def close(self):
        self.closed = True


class FakeParamiko:
    def __init__(self, chan):
        self.chan = chan
        self.opened = False

    def invoke_shell(self, **kw):
        self.opened = True
        return self.chan


def make_client(chan, elevate_secret=ADMIN_PW, elevate_command="administrator", **cfg):
    c = SafeSSHClient("rtx", "claude-rtx", 22,
                      credential_getter=lambda h, u: LOGIN_PW,
                      elevate_getter=lambda h: elevate_secret)
    c.elevate_command = elevate_command
    for k, v in cfg.items():
        setattr(c, k, v)
    c._client = FakeParamiko(chan)
    return c


def admin_only(chan):
    return "ok\r\n" if chan.admin else "Error: 管理者のみ\r\n"


# --- 昇格の成功 ---

def test_elevate_success_runs_commands_in_order():
    chan = RouterChannel(responses={"show config": admin_only, "save": "セーブ中...終了\r\n"})
    c = make_client(chan)
    r = c.exec_shell("show config\nsave", timeout=5, elevate=True)
    assert r == ExecResult(0, "ok\nセーブ中...終了\n", "")
    assert chan.sent == ["administrator\r", ADMIN_PW + "\r", "show config\r\n", "save\r\n"]
    assert chan.closed


def test_elevate_without_password_prompt():
    chan = RouterChannel(need_password=False, responses={"show config": admin_only})
    r = make_client(chan).exec_shell("show config", timeout=5, elevate=True)
    assert r.exit_code == 0 and r.stdout == "ok\n"
    assert ADMIN_PW + "\r" not in chan.sent


def test_elevate_custom_command():
    chan = RouterChannel(responses={"show run": admin_only})
    orig = chan.send

    def send(data):
        # "enable" を administrator と同じに扱う
        orig("administrator\r" if data.strip() == "enable" else data)
    chan.send = send
    r = make_client(chan, elevate_command="enable").exec_shell("show run", timeout=5,
                                                               elevate=True)
    assert r.stdout == "ok\n"


def test_elevate_stops_after_failing_command():
    chan = RouterChannel(responses={"bad": "Error: Invalid command\r\n", "good": "x\r\n"})
    r = make_client(chan).exec_shell("bad\ngood", timeout=5, elevate=True)
    assert r.exit_code == 1
    assert "good\r\n" not in chan.sent
    assert "以降の 1 行は実行していません" in r.stderr


# --- 昇格の失敗 ---

def test_elevate_wrong_password_does_not_run_command():
    chan = RouterChannel(password="something-else", responses={"show config": admin_only})
    with pytest.raises(ElevationError) as ei:
        make_client(chan).exec_shell("show config", timeout=5, elevate=True)
    msg = str(ei.value)
    assert "昇格に失敗" in msg and "パスワードが間違っています" in msg
    assert ADMIN_PW not in msg
    assert "show config\r\n" not in chan.sent
    assert chan.closed


def test_elevate_reprompt_is_failure_and_password_sent_once():
    chan = RouterChannel(password="something-else", reprompt=True)
    with pytest.raises(ElevationError):
        make_client(chan).exec_shell("show config", timeout=5, elevate=True)
    assert chan.sent.count(ADMIN_PW + "\r") == 1
    assert "show config\r\n" not in chan.sent


def test_elevate_fails_when_prompt_not_admin():
    # 失敗の文言が既定と違っても、プロンプトが # にならなければ失敗とみなす
    chan = RouterChannel(password="something-else", wrong_msg="???")
    with pytest.raises(ElevationError):
        make_client(chan).exec_shell("show config", timeout=5, elevate=True)
    assert "show config\r\n" not in chan.sent


def test_elevate_password_prompt_timeout():
    chan = RouterChannel()
    with pytest.raises(TimeoutError):
        make_client(chan, elevate_prompt_pattern=r"Secret:\s*$").exec_shell(
            "show config", timeout=1, elevate=True)
    assert ADMIN_PW + "\r" not in chan.sent
    assert "show config\r\n" not in chan.sent


# --- 未登録 ---

def test_elevate_not_registered_secret_missing():
    chan = RouterChannel()
    c = make_client(chan, elevate_secret=None)
    with pytest.raises(ElevationError) as ei:
        c.exec_shell("show config", timeout=5, elevate=True)
    assert "auth set-elevate rtx" in str(ei.value)
    assert not c._client.opened and chan.sent == []


def test_elevate_not_registered_config_missing():
    chan = RouterChannel()
    c = make_client(chan, elevate_command=None)
    with pytest.raises(ElevationError):
        c.exec_shell("show config", timeout=5, elevate=True)
    assert not c._client.opened


# --- 値が出力に出ない ---

def test_elevate_secret_masked_in_output():
    chan = RouterChannel(responses={
        "show config": f"login password {ADMIN_PW}\r\nlogin user x {LOGIN_PW}\r\n"})
    r = make_client(chan).exec_shell("show config", timeout=5, elevate=True)
    assert ADMIN_PW not in r.stdout and LOGIN_PW not in r.stdout
    assert r.stdout.count("[REDACTED]") == 2


def test_elevate_secret_masked_when_device_echoes_password():
    chan = RouterChannel(password="something-else",
                         wrong_msg=f"bad password: {ADMIN_PW}")
    with pytest.raises(ElevationError) as ei:
        make_client(chan).exec_shell("show config", timeout=5, elevate=True)
    assert ADMIN_PW not in str(ei.value) and "[REDACTED]" in str(ei.value)


# --- storage ---

def test_storage_elevate_separate_key(env):
    storage.save_host_config("rtx", "claude-rtx", shell_mode=True)
    storage.set_credential("rtx", "claude-rtx", LOGIN_PW)
    storage.set_elevate("rtx", ADMIN_PW, "administrator", prompt_pattern=r"Password:\s*$")
    assert env[("safe-ssh", "claude-rtx@rtx")] == LOGIN_PW
    assert env[("safe-ssh", "elevate:rtx")] == ADMIN_PW
    text = storage.get_config_path().read_text(encoding="utf-8")
    assert ADMIN_PW not in text
    cfg = storage.get_host_config("rtx")
    assert storage.has_elevate(cfg) and cfg["elevate_prompt_pattern"] == r"Password:\s*$"
    # auth set で再登録しても昇格の設定は残る
    storage.save_host_config("rtx", "claude-rtx", shell_mode=True)
    assert storage.has_elevate(storage.get_host_config("rtx"))
    assert storage.delete_elevate("rtx") is True
    assert ("safe-ssh", "elevate:rtx") not in env
    assert not storage.has_elevate(storage.get_host_config("rtx"))
    assert storage.get_credential("rtx") == LOGIN_PW
    assert storage.delete_elevate("rtx") is False


def test_storage_set_elevate_requires_host():
    with pytest.raises(KeyError):
        storage.set_elevate("nohost", ADMIN_PW)


def test_client_reads_elevate_config(env):
    storage.save_host_config("rtx", "claude-rtx", shell_mode=True)
    storage.set_elevate("rtx", ADMIN_PW, "administrator", fail_pattern="NG")
    c = SafeSSHClient("rtx")
    assert c.elevate_command == "administrator" and c.elevate_fail_pattern == "NG"
    assert c._fetch_elevate_secret() == ADMIN_PW


# --- CLI ---

def run_cli(argv):
    with pytest.raises(SystemExit) as e:
        cli.main(argv)
    return e.value.code


def test_cli_set_elevate_list_delete(env, monkeypatch, capsys):
    storage.save_host_config("rtx", "claude-rtx", shell_mode=True)
    storage.set_credential("rtx", "claude-rtx", LOGIN_PW)
    prompts = []
    monkeypatch.setattr("getpass.getpass", lambda prompt="": prompts.append(prompt) or ADMIN_PW)
    assert run_cli(["auth", "set-elevate", "rtx", "--prompt-pattern", "Password:"]) == 0
    assert env[("safe-ssh", "elevate:rtx")] == ADMIN_PW
    assert len(prompts) == 1
    assert run_cli(["auth", "list"]) == 0
    out = capsys.readouterr().out
    assert "elevate=administrator" in out and ADMIN_PW not in out
    assert run_cli(["auth", "delete", "rtx", "--elevate"]) == 0
    assert ("safe-ssh", "elevate:rtx") not in env
    assert storage.get_credential("rtx") == LOGIN_PW
    assert run_cli(["auth", "delete", "rtx", "--elevate"]) == 1


def test_cli_full_delete_removes_elevate(env, monkeypatch):
    storage.save_host_config("rtx", "claude-rtx", shell_mode=True)
    storage.set_credential("rtx", "claude-rtx", LOGIN_PW)
    storage.set_elevate("rtx", ADMIN_PW)
    assert run_cli(["auth", "delete", "rtx"]) == 0
    assert env == {}
    assert storage.get_host_config("rtx") is None


def test_cli_set_elevate_unknown_host(monkeypatch):
    monkeypatch.setattr("getpass.getpass", lambda prompt="": pytest.fail("聞いてはいけない"))
    assert run_cli(["auth", "set-elevate", "nohost"]) == 2


def test_cli_set_elevate_bad_regex(monkeypatch):
    storage.save_host_config("rtx", "claude-rtx")
    monkeypatch.setattr("getpass.getpass", lambda prompt="": pytest.fail("聞いてはいけない"))
    assert run_cli(["auth", "set-elevate", "rtx", "--prompt-pattern", "("]) == 2


class FakeClient:
    shell_mode = True
    prompt_pattern = None

    def __init__(self, exc=None):
        self.calls = []
        self.exc = exc

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def exec_command(self, cmd, timeout=30):
        self.calls.append(("exec", cmd))
        return ExecResult(0, "", "")

    def exec_shell(self, cmd, timeout=30, prompt_pattern=None, elevate=False):
        self.calls.append(("shell", cmd, elevate))
        if self.exc:
            raise self.exc
        return ExecResult(0, "done\n", "")


def test_cli_run_elevate(monkeypatch, capsys):
    fake = FakeClient()
    monkeypatch.setattr(cli, "_make_client", lambda args: fake)
    assert run_cli(["run", "rtx", "--elevate", "--json", "--", "show config"]) == 0
    assert fake.calls == [("shell", "show config", True)]
    fake.calls.clear()
    assert run_cli(["run", "rtx", "--json", "--", "show status"]) == 0
    assert fake.calls == [("shell", "show status", False)]


def test_cli_run_elevate_failure_json(monkeypatch, capsys):
    fake = FakeClient(ElevationError("管理者への昇格に失敗しました（コマンドは実行していません）: x"))
    monkeypatch.setattr(cli, "_make_client", lambda args: fake)
    assert run_cli(["run", "rtx", "--elevate", "--json", "--", "show config"]) == 255
    res = json.loads(capsys.readouterr().out)
    assert "昇格に失敗" in res["error"]


def test_cli_run_elevate_still_blocks_dangerous(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr(cli, "_make_client", lambda args: fake)
    assert run_cli(["run", "rtx", "--elevate", "--", "rm -rf /"]) == 2
    assert fake.calls == []


# --- MCP ---

def test_mcp_run_command_elevate(monkeypatch):
    fake = FakeClient()
    monkeypatch.setattr(mcp, "_make_client", lambda host: fake)
    res = mcp._tool_run_command({"host": "rtx", "command": "show config", "elevate": True})
    assert not res["isError"] and "done" in res["content"][0]["text"]
    assert fake.calls == [("shell", "show config", True)]
    props = mcp.TOOLS[0]["inputSchema"]["properties"]
    assert props["elevate"]["type"] == "boolean" and props["elevate"]["default"] is False


def test_mcp_run_command_elevate_failure(monkeypatch):
    fake = FakeClient(ElevationError("管理者への昇格に失敗しました（コマンドは実行していません）: x"))
    monkeypatch.setattr(mcp, "_make_client", lambda host: fake)
    res = mcp._tool_run_command({"host": "rtx", "command": "show config", "elevate": True})
    assert res["isError"] and "昇格に失敗" in res["content"][0]["text"]


def test_mcp_list_hosts_shows_only_registration(env):
    storage.save_host_config("rtx", "claude-rtx", shell_mode=True)
    storage.save_host_config("srv", "ubuntu")
    storage.set_credential("rtx", "claude-rtx", LOGIN_PW)
    storage.set_elevate("rtx", ADMIN_PW)
    text = mcp._tool_list_hosts({})["content"][0]["text"]
    assert ADMIN_PW not in text and LOGIN_PW not in text
    hosts = {h["host"]: h for h in json.loads(text)}
    assert hosts["rtx"]["elevate_registered"] is True
    assert hosts["srv"]["elevate_registered"] is False
