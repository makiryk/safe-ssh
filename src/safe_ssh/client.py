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

# 昇格の既定値
DEFAULT_ELEVATE_PROMPT = storage.DEFAULT_ELEVATE_PROMPT
# 昇格後の管理者プロンプト（Yamaha RTX・Cisco 等は "#"）
DEFAULT_ELEVATED_PROMPT = r"#\s*$"
# 昇格に失敗したときの機器の応答
DEFAULT_ELEVATE_FAIL = (r"パスワードが(間違|違)|incorrect|bad (secrets|password)|access denied"
                        r"|authentication fail|permission denied|invalid password|login failed")


class ElevationError(RuntimeError):
    """管理者への昇格に失敗した（このときコマンドは実行していない）。"""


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
        elevate_getter: Callable | None = None,
    ):
        cfg = storage.get_host_config(host) or {}
        self.host = host
        self.user = user or cfg.get("user")
        self.port = port or cfg.get("port") or 22
        self.key_path = key_path or cfg.get("key_path")
        self.shell_mode = bool(cfg.get("shell_mode", False))
        self.prompt_pattern = cfg.get("prompt_pattern")
        # 昇格の手順（値は keyring にだけあり、ここには持たない）
        self.elevate_command = cfg.get("elevate_command")
        self.elevate_prompt_pattern = cfg.get("elevate_prompt_pattern")
        self.elevate_fail_pattern = cfg.get("elevate_fail_pattern")
        self.elevated_prompt_pattern = cfg.get("elevated_prompt_pattern")
        self._getter = credential_getter
        self._elevate_getter = elevate_getter
        # 既定は未知ホストを拒否（MITM 対策）。
        self._policy = host_key_policy or paramiko.RejectPolicy()
        self._client: paramiko.SSHClient | None = None

    def _fetch_secret(self) -> str | None:
        """シークレットを取得して返す。呼び出し側はローカル変数でのみ扱うこと。"""
        if self._getter is not None:
            return self._getter(self.host, self.user)
        return storage.get_credential(self.host, self.user)

    def _fetch_elevate_secret(self) -> str | None:
        """昇格用パスワードを取得して返す。呼び出し側はローカル変数でのみ扱うこと。"""
        if self._elevate_getter is not None:
            return self._elevate_getter(self.host)
        return storage.get_elevate_credential(self.host)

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
                   prompt_pattern: str | None = None, elevate: bool = False) -> ExecResult:
        """PTY 付き対話 shell でコマンドを実行する（exec 非対応機器向け）。

        cmd に改行があれば 1 行ずつ順に送る。エラー出力を検知したらそこで止め、
        残りの行は送らない。elevate=True のときは、先に管理者へ昇格してから実行する。
        """
        if self._client is None:
            raise RuntimeError("未接続です。connect() を先に呼んでください")
        try:
            prompt_re = re.compile(prompt_pattern or DEFAULT_PROMPT_PATTERN)
        except re.error as e:
            raise ValueError(f"prompt_pattern が不正な正規表現です: {e}") from None
        commands = [ln.strip() for ln in cmd.replace("\r\n", "\n").split("\n") if ln.strip()]
        if not commands:
            raise ValueError("実行するコマンドが空です")
        elevate_res = self._compile_elevate() if elevate else None
        elevate_secret = self._fetch_elevate_secret() if elevate else None
        if elevate and not elevate_secret:
            raise ElevationError(
                f"{self.host} の昇格用パスワードが登録されていません。"
                f"ユーザーに `safe-ssh auth set-elevate {self.host}` での登録を依頼してください"
                "（コマンドは実行していません）")
        secret = self._fetch_secret()
        secrets = [s for s in (secret, elevate_secret) if s]
        chan = self._client.invoke_shell(term="vt100", width=120, height=24)
        try:
            deadline = time.monotonic() + timeout
            self._read_until_prompt(chan, prompt_re, deadline, timeout, "初期プロンプト")
            if elevate:
                self._elevate(chan, prompt_re, elevate_res, elevate_secret, secrets,
                              deadline, timeout)
            elevate_secret = None
            parts: list[str] = []
            err_lines: list[str] = []
            for i, c in enumerate(commands):
                chan.send(c + "\r\n")
                raw = self._read_until_prompt(chan, prompt_re, deadline, timeout, "コマンド完了")
                part = mask_secrets(self._clean_shell_output(raw, c, prompt_re), secrets)
                parts.append(part)
                err_lines = [ln for ln in part.splitlines() if _ERROR_LINE_RE.match(ln)]
                if err_lines:
                    rest = commands[i + 1:]
                    if rest:
                        err_lines.append(
                            f"[safe-ssh] エラーのため以降の {len(rest)} 行は実行していません: "
                            + mask_secrets(" / ".join(rest), secrets))
                    break
        finally:
            chan.close()
            secret = None
            elevate_secret = None
            secrets = None
        text = "".join(parts)
        if err_lines:
            return ExecResult(1, text, "\n".join(err_lines) + "\n")
        return ExecResult(0, text, "")

    def _compile_elevate(self):
        if not self.elevate_command:
            raise ElevationError(
                f"{self.host} の昇格用パスワードが登録されていません。"
                f"ユーザーに `safe-ssh auth set-elevate {self.host}` での登録を依頼してください"
                "（コマンドは実行していません）")
        try:
            return (re.compile(self.elevate_prompt_pattern or DEFAULT_ELEVATE_PROMPT),
                    re.compile(self.elevate_fail_pattern or DEFAULT_ELEVATE_FAIL, re.IGNORECASE),
                    re.compile(self.elevated_prompt_pattern or DEFAULT_ELEVATED_PROMPT))
        except re.error as e:
            raise ValueError(f"昇格の設定に不正な正規表現があります: {e}") from None

    def _elevate(self, chan, prompt_re, elevate_res, elevate_secret: str,
                 secrets: list[str], deadline: float, timeout: int) -> None:
        """昇格コマンドを送り、パスワードのプロンプトに保存済みの値で答える。

        失敗（拒否の応答・パスワードの再要求・管理者プロンプトにならない）は
        ElevationError。パスワードは再送しない（ロックアウト防止）。
        """
        pw_re, fail_re, ok_re = elevate_res
        # "\r" だけで送る。"\r\n" だと Yamaha RTX は残った "\n" を空のパスワードとして
        # 読み、昇格に失敗する（2026-12-08 実機で確認）
        chan.send(self.elevate_command + "\r")
        out, idx = self._read_until(chan, [pw_re, prompt_re], deadline, timeout,
                                    "昇格のパスワード要求")
        after, reprompted = out, False
        if idx == 0:
            chan.send(elevate_secret + "\r")
            after, idx = self._read_until(chan, [pw_re, prompt_re], deadline, timeout,
                                          "昇格の結果")
            reprompted = idx == 0
        last_line = after.rsplit("\n", 1)[-1]
        if reprompted or fail_re.search(after) or not ok_re.search(last_line):
            lines = [ln.strip() for ln in after.split("\n") if ln.strip()]
            detail = mask_secrets(" / ".join(lines[-3:]), secrets)
            raise ElevationError(
                f"管理者への昇格に失敗しました（コマンドは実行していません）: {detail}")

    @staticmethod
    def _read_until_prompt(chan, prompt_re, deadline: float, timeout: int, what: str,
                           settle: float = 0.15) -> str:
        return SafeSSHClient._read_until(chan, [prompt_re], deadline, timeout, what, settle)[0]

    @staticmethod
    def _read_until(chan, patterns, deadline: float, timeout: int, what: str,
                    settle: float = 0.15) -> tuple[str, int]:
        """最終行がいずれかのパターンに合うまで読む。(整形済みの出力, 合ったパターンの番号)。"""
        buf = ""
        last_data = time.monotonic()

        def match(line: str) -> int:
            if not line.strip():
                return -1
            for i, p in enumerate(patterns):
                if p.search(line):
                    return i
            return -1

        while True:
            got = False
            while chan.recv_ready():
                buf += chan.recv(65536).decode("utf-8", "replace")
                got = True
            if got:
                last_data = time.monotonic()
            clean = _ANSI_RE.sub("", buf).replace("\r\n", "\n").replace("\r", "\n")
            last_line = clean.rsplit("\n", 1)[-1]
            idx = match(last_line)
            if _MORE_RE.search(last_line):
                chan.send(" ")
                buf = _MORE_RE.sub("", clean)
                last_data = time.monotonic()
            elif idx >= 0 and time.monotonic() - last_data >= settle:
                return clean, idx
            if chan.closed or chan.exit_status_ready():
                if chan.recv_ready():
                    continue
                if idx >= 0:
                    return clean, idx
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
