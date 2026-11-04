"""非対話型セキュア SSH クライアント。"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Callable

import paramiko

from . import storage
from .masking import mask_secrets


_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[()][0-9A-B]|\x1b[=>]")
# 既定プロンプト: 行末が > # $ % （任意の空白）で終わる
DEFAULT_PROMPT_PATTERN = r"[>#$%]\s*$"
# 機器が返すエラー出力の検知（行頭）
_ERROR_LINE_RE = re.compile(
    r"^\s*(Error\b|Invalid (command|input|parameter)|% ?(Invalid|Unknown|Ambiguous|Incomplete))",
    re.IGNORECASE)
# ページャー表示（Yamaha: ---つづく---- 等）
_MORE_RE = re.compile(r"-{2,}\s*(more|つづく|続く)\s*-{2,}\s*$", re.IGNORECASE)

_KEY_CLASSES = [getattr(paramiko, n) for n in ("RSAKey", "Ed25519Key", "ECDSAKey", "DSSKey")
                if hasattr(paramiko, n)]


def load_private_key(path: str, passphrase: str | None = None) -> paramiko.PKey:
    """RSA → Ed25519 → ECDSA → DSS の順に試して秘密鍵を読み込む。

    paramiko の key_filename 経由では鍵種別の判定順の都合で OpenSSH 形式の RSA 鍵が
    "Invalid key" になることがあるため、明示的に読み込んで pkey として渡す。
    """
    errors: list[Exception] = []
    for cls in _KEY_CLASSES:
        try:
            return cls.from_private_key_file(path, password=passphrase)
        except Exception as e:  # noqa: BLE001 - 種別違いは SSHException 以外も出し得る
            errors.append(e)
    for e in errors:
        if isinstance(e, paramiko.PasswordRequiredException):
            raise e
    raise paramiko.SSHException(
        f"秘密鍵を読み込めませんでした（対応形式でない、またはパスフレーズが誤りです）: {path}")


@dataclass
class ExecResult:
    exit_code: int
    stdout: str
    stderr: str


class SafeSSHClient:
    def __init__(
        self,
        host: str,
        user: str | None = None,
        port: int | None = None,
        key_path: str | None = None,
        credential_getter: Callable | None = None,
        host_key_policy: paramiko.MissingHostKeyPolicy | None = None,
    ):
        cfg = storage.get_host_config(host) or {}
        self.host = host
        self.user = user or cfg.get("user")
        self.port = port or cfg.get("port") or 22
        self.key_path = key_path or cfg.get("key_path")
        self.shell_mode = bool(cfg.get("shell_mode", False))
        self.prompt_pattern = cfg.get("prompt_pattern")
        self._getter = credential_getter
        # 既定は未知ホストを拒否（MITM 対策）。
        self._policy = host_key_policy or paramiko.RejectPolicy()
        self._client: paramiko.SSHClient | None = None

    def _fetch_secret(self) -> str | None:
        """シークレットを取得して返す。呼び出し側はローカル変数でのみ扱うこと。"""
        if self._getter is not None:
            return self._getter(self.host, self.user)
        return storage.get_credential(self.host, self.user)

    def connect(self) -> None:
        if not self.user:
            raise ValueError("ユーザー名が指定されていません")
        client = paramiko.SSHClient()
        client.load_system_host_keys()
        client.set_missing_host_key_policy(self._policy)
        secret = self._fetch_secret()
        try:
            kwargs = {
                "hostname": self.host,
                "port": self.port,
                "username": self.user,
                "timeout": 15,
                "banner_timeout": 15,
                "auth_timeout": 15,
            }
            if self.key_path:
                pkey = load_private_key(self.key_path, secret)
                kwargs.update(pkey=pkey, look_for_keys=False, allow_agent=False)
                if pkey.get_name() == "ssh-rsa":
                    kwargs["disabled_algorithms"] = {"pubkeys": ["ssh-rsa"]}
            elif secret is not None:
                kwargs.update(password=secret, look_for_keys=False, allow_agent=False)
            client.connect(**kwargs)
        except Exception as e:
            client.close()
            masked = mask_secrets(str(e), [secret] if secret else [])
            # 元例外（引数にシークレットを含み得る）を連鎖させずに再送出
            raise RuntimeError(f"SSH接続に失敗しました ({type(e).__name__}): {masked}") from None
        finally:
            kwargs = None
            secret = None
        self._client = client

    def exec_command(self, cmd: str, timeout: int = 30) -> ExecResult:
        if self._client is None:
            raise RuntimeError("未接続です。connect() を先に呼んでください")
        stdin, stdout, _stderr = self._client.exec_command(cmd, timeout=timeout, get_pty=False)
        stdin.close()
        chan = stdout.channel
        out, err = bytearray(), bytearray()
        deadline = time.monotonic() + timeout
        while True:
            while chan.recv_ready():
                out += chan.recv(65536)
            while chan.recv_stderr_ready():
                err += chan.recv_stderr(65536)
            if chan.exit_status_ready() or chan.closed:
                # 終了後に残ったデータを回収（EOF で空バイト列が返る）
                while True:
                    data = chan.recv(65536)
                    if not data:
                        break
                    out += data
                while True:
                    data = chan.recv_stderr(65536)
                    if not data:
                        break
                    err += data
                break
            if time.monotonic() > deadline:
                chan.close()
                raise TimeoutError(f"コマンドが {timeout} 秒以内に終了しませんでした")
            time.sleep(0.02)
        code = chan.recv_exit_status()
        # マスキング用に都度取得し、使用後すぐ破棄する（属性には保持しない）
        secret = self._fetch_secret()
        secrets = [secret] if secret else []
        try:
            return ExecResult(
                code,
                mask_secrets(out.decode("utf-8", "replace"), secrets),
                mask_secrets(err.decode("utf-8", "replace"), secrets),
            )
        finally:
            secret = None
            secrets = None

    def exec_shell(self, cmd: str, timeout: int = 30,
                   prompt_pattern: str | None = None) -> ExecResult:
        """PTY 付き対話 shell でコマンドを実行する（exec 非対応機器向け）。"""
        if self._client is None:
            raise RuntimeError("未接続です。connect() を先に呼んでください")
        try:
            prompt_re = re.compile(prompt_pattern or DEFAULT_PROMPT_PATTERN)
        except re.error as e:
            raise ValueError(f"prompt_pattern が不正な正規表現です: {e}") from None
        chan = self._client.invoke_shell(term="vt100", width=120, height=24)
        try:
            deadline = time.monotonic() + timeout
            self._read_until_prompt(chan, prompt_re, deadline, timeout, "初期プロンプト")
            chan.send(cmd + "\r\n")
            raw = self._read_until_prompt(chan, prompt_re, deadline, timeout, "コマンド完了")
        finally:
            chan.close()
        text = self._clean_shell_output(raw, cmd, prompt_re)
        secret = self._fetch_secret()
        secrets = [secret] if secret else []
        try:
            text = mask_secrets(text, secrets)
        finally:
            secret = None
            secrets = None
        err_lines = [ln for ln in text.splitlines() if _ERROR_LINE_RE.match(ln)]
        if err_lines:
            return ExecResult(1, text, "\n".join(err_lines) + "\n")
        return ExecResult(0, text, "")

    @staticmethod
    def _read_until_prompt(chan, prompt_re, deadline: float, timeout: int, what: str,
                           settle: float = 0.15) -> str:
        buf = ""
        last_data = time.monotonic()
        while True:
            got = False
            while chan.recv_ready():
                buf += chan.recv(65536).decode("utf-8", "replace")
                got = True
            if got:
                last_data = time.monotonic()
            clean = _ANSI_RE.sub("", buf).replace("\r\n", "\n").replace("\r", "\n")
            last_line = clean.rsplit("\n", 1)[-1]
            if _MORE_RE.search(last_line):
                chan.send(" ")
                buf = _MORE_RE.sub("", clean)
                last_data = time.monotonic()
            elif (last_line.strip() and prompt_re.search(last_line)
                  and time.monotonic() - last_data >= settle):
                return clean
            if chan.closed or chan.exit_status_ready():
                if chan.recv_ready():
                    continue
                if last_line.strip() and prompt_re.search(last_line):
                    return clean
                raise RuntimeError(f"チャネルが閉じられました（{what}の待機中）")
            if time.monotonic() > deadline:
                raise TimeoutError(f"{what}が {timeout} 秒以内に得られませんでした")
            time.sleep(0.02)

    @staticmethod
    def _clean_shell_output(raw: str, cmd: str, prompt_re) -> str:
        """エコーバック・末尾プロンプトを除去する。"""
        lines = raw.split("\n")
        if lines and prompt_re.search(lines[-1]):
            lines.pop()
        stripped = cmd.strip()
        if stripped:
            for i, ln in enumerate(lines):
                if ln.rstrip().endswith(stripped):
                    lines = lines[i + 1:]
                    break
        out = "\n".join(ln.rstrip() for ln in lines).strip("\n")
        return out + "\n" if out else ""

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def __enter__(self) -> "SafeSSHClient":
        self.connect()
        return self

    def __exit__(self, *exc) -> None:
        self.close()
