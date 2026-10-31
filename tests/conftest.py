"""インプロセスのモックSSHサーバー fixture（Paramiko ServerInterface）。

外部 sshd 不要。127.0.0.1 のランダムな空きポートで待ち受け、
テスト終了時に安全にシャットダウンする。
対応: パスワード認証 / 公開鍵認証 / exec コマンド（echo, exit, whoami, stderr）。
"""

from __future__ import annotations

import shlex
import socket
import threading
import time
from dataclasses import dataclass

import paramiko
import pytest

MOCK_USER = "testuser"
MOCK_PASSWORD = "test-password-not-secret"


class MockServer(paramiko.ServerInterface):
    def __init__(self, authorized_key: paramiko.PKey):
        self.authorized_key = authorized_key

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def get_allowed_auths(self, username):
        return "password,publickey"

    def check_auth_password(self, username, password):
        if username == MOCK_USER and password == MOCK_PASSWORD:
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        if username == MOCK_USER and key == self.authorized_key:
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_channel_exec_request(self, channel, command):
        cmd = command.decode() if isinstance(command, bytes) else command
        threading.Thread(target=self._run, args=(channel, cmd), daemon=True).start()
        return True

    @staticmethod
    def _run(channel, cmd: str):
        try:
            parts = shlex.split(cmd)
        except ValueError:
            parts = []
        status = 127
        if parts and parts[0] == "echo":
            channel.sendall((" ".join(parts[1:]) + "\n").encode())
            status = 0
        elif parts and parts[0] == "whoami":
            channel.sendall((MOCK_USER + "\n").encode())
            status = 0
        elif parts and parts[0] == "stderr":
            channel.sendall_stderr((" ".join(parts[1:]) + "\n").encode())
            status = 0
        elif parts and parts[0] == "exit" and len(parts) > 1 and parts[1].isdigit():
            status = int(parts[1])
        else:
            channel.sendall_stderr(f"command not found: {cmd}\n".encode())
        # exec 要求への成功応答が送られる前に閉じるとトランスポートが落ちるため、少し待つ
        time.sleep(0.1)
        try:
            channel.send_exit_status(status)
            channel.shutdown_write()
            channel.close()
        except (EOFError, OSError, paramiko.SSHException):
            pass  # クライアントが先に切断した場合は無視


@dataclass
class MockSSHInfo:
    host: str
    port: int
    username: str
    password: str
    client_key: paramiko.PKey  # 認可済みの公開鍵に対応する秘密鍵（テスト用に生成）
    other_key: paramiko.PKey  # 未認可の鍵


class _ServerHandle:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))  # ランダムな空きポート
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.stop = threading.Event()
        self.transports: list[paramiko.Transport] = []
        self.host_key = paramiko.RSAKey.generate(2048)
        self.client_key = paramiko.RSAKey.generate(2048)
        self.other_key = paramiko.RSAKey.generate(2048)
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            conn.settimeout(None)
            t = paramiko.Transport(conn)
            t.add_server_key(self.host_key)
            self.transports.append(t)
            try:
                t.start_server(server=MockServer(self.client_key))
            except (paramiko.SSHException, EOFError, OSError):
                pass

    def close(self):
        self.stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=5)
        for t in self.transports:
            try:
                t.close()
            except Exception:
                pass


@pytest.fixture
def mock_ssh_server():
    handle = _ServerHandle()
    handle.thread.start()
    try:
        yield MockSSHInfo(
            host="127.0.0.1",
            port=handle.port,
            username=MOCK_USER,
            password=MOCK_PASSWORD,
            client_key=handle.client_key,
            other_key=handle.other_key,
        )
    finally:
        handle.close()
