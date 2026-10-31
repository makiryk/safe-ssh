"""非対話型セキュア SSH クライアント。"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable

import paramiko

from . import storage
from .masking import mask_secrets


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
                kwargs.update(key_filename=self.key_path, passphrase=secret,
                              look_for_keys=False, allow_agent=False)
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

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def __enter__(self) -> "SafeSSHClient":
        self.connect()
        return self

    def __exit__(self, *exc) -> None:
        self.close()
