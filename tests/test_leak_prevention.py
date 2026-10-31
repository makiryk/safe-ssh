"""資格情報漏洩防止・セキュリティ回帰テスト。

パスワード、秘密鍵パスフレーズ、秘密鍵ブロックが
AIプロセスの標準出力・標準エラー出力・例外・設定JSON・クライアント内部属性に
平文で露出しないことを厳格に検証する。
"""

from __future__ import annotations

import io
import json
import pytest

from safe_ssh import storage
from safe_ssh.cli import main
from safe_ssh.client import SafeSSHClient
from safe_ssh.masking import REDACTED


class _MemoryKeyring:
    def __init__(self):
        self.store = {}

    def set_password(self, service, key, password):
        self.store[(service, key)] = password

    def get_password(self, service, key):
        return self.store.get((service, key))

    def delete_password(self, service, key):
        self.store.pop((service, key), None)


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    """各テストで独立した設定ファイルとインメモリkeyringを使用する"""
    kr = _MemoryKeyring()
    monkeypatch.setattr(storage, "keyring", kr)
    cfg_file = tmp_path / "config.json"
    monkeypatch.setattr(storage, "CONFIG_PATH", cfg_file)
    return kr, cfg_file


def test_password_masked_when_echoed_from_remote(mock_ssh_server, monkeypatch):
    """リモート側でパスワードと同じ文字列が出力されても自動マスクされること"""
    secret = mock_ssh_server.password
    storage.save_host_config(mock_ssh_server.host, mock_ssh_server.username, mock_ssh_server.port)
    storage.set_credential(mock_ssh_server.host, mock_ssh_server.username, secret)

    import paramiko
    client = SafeSSHClient(
        mock_ssh_server.host,
        host_key_policy=paramiko.AutoAddPolicy(),
    )
    with client:
        # モックサーバーの echo コマンドでパスワードを出力させてみる
        res = client.exec_command(f"echo {secret}")
        assert secret not in res.stdout
        assert REDACTED in res.stdout


def test_private_key_block_masked_in_output():
    """秘密鍵ブロック（BEGIN〜END）が出力に含まれていた場合にマスクされること"""
    from safe_ssh.masking import mask_secrets

    fake_output = (
        "Here is your key:\n"
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAA=\n"
        "-----END OPENSSH PRIVATE KEY-----\n"
        "done."
    )
    masked = mask_secrets(fake_output, [])
    assert "-----BEGIN OPENSSH PRIVATE KEY-----" not in masked
    assert "b3BlbnNzaC1rZXktdjE" not in masked
    assert REDACTED in masked
    assert "Here is your key:\n[REDACTED]\ndone." == masked


def test_client_attributes_contain_no_secrets(mock_ssh_server):
    """SafeSSHClient インスタンスの全属性を探索し、シークレット文字列が残っていないこと"""
    secret = mock_ssh_server.password
    storage.save_host_config(mock_ssh_server.host, mock_ssh_server.username, mock_ssh_server.port)
    storage.set_credential(mock_ssh_server.host, mock_ssh_server.username, secret)

    import paramiko
    client = SafeSSHClient(mock_ssh_server.host, host_key_policy=paramiko.AutoAddPolicy())
    with client:
        # 接続中・接続後の属性をすべてチェック
        for k, v in vars(client).items():
            assert secret not in str(v), f"シークレットが属性 {k} に残存しています: {v}"

    # クローズ後もチェック
    for k, v in vars(client).items():
        assert secret not in str(v), f"クローズ後もシークレットが属性 {k} に残存しています: {v}"


def test_exception_message_does_not_leak_secret(mock_ssh_server):
    """接続失敗時の例外メッセージにシークレットが含まれないこと"""
    secret = "super-secret-password-12345"
    storage.save_host_config(mock_ssh_server.host, "wronguser", mock_ssh_server.port)
    storage.set_credential(mock_ssh_server.host, "wronguser", secret)

    import paramiko
    client = SafeSSHClient(
        mock_ssh_server.host,
        user="wronguser",
        host_key_policy=paramiko.AutoAddPolicy(),
    )
    with pytest.raises(RuntimeError) as exc_info:
        client.connect()

    err_msg = str(exc_info.value)
    assert secret not in err_msg
    assert "SSH接続に失敗しました" in err_msg


def test_config_json_never_contains_secret(mock_ssh_server, isolated_env):
    """メタデータ設定JSONファイルにパスワード・パスフレーズが保存されないこと"""
    _, cfg_file = isolated_env
    secret = "secret-pass-phrase-to-check"

    # auth set 相当の保存処理を実行
    storage.save_host_config("myhost", "myuser", 2222, "/path/to/key")
    storage.set_credential("myhost", "myuser", secret)

    raw_json = cfg_file.read_text(encoding="utf-8")
    assert secret not in raw_json

    data = json.loads(raw_json)
    assert "myhost" in data["hosts"]
    assert "password" not in data["hosts"]["myhost"]
    assert "secret" not in data["hosts"]["myhost"]


def test_cli_json_mode_never_contains_secret(mock_ssh_server, monkeypatch, capsys):
    """--json モードでの実行結果JSONに生シークレットが出現しないこと"""
    import paramiko
    from safe_ssh import cli
    monkeypatch.setattr(cli, "_make_client",
                        lambda a: SafeSSHClient(a.host, a.user, a.port, a.key,
                                               host_key_policy=paramiko.AutoAddPolicy()))

    secret = mock_ssh_server.password
    storage.save_host_config(mock_ssh_server.host, mock_ssh_server.username, mock_ssh_server.port)
    storage.set_credential(mock_ssh_server.host, mock_ssh_server.username, secret)

    with pytest.raises(SystemExit) as e:
        main(["run", mock_ssh_server.host, "--json", "--", "echo", secret])
    assert e.value.code == 0

    captured = capsys.readouterr()
    assert secret not in captured.out
    assert secret not in captured.err

    result = json.loads(captured.out)
    assert result["exit_code"] == 0
    assert secret not in result["stdout"]
    assert REDACTED in result["stdout"]


def test_cli_auth_list_never_contains_secret(monkeypatch, capsys):
    """safe-ssh auth list の標準出力にシークレットが出現しないこと"""
    secret = "hidden-secret-pass-999"
    storage.save_host_config("prod-srv", "admin", 22)
    storage.set_credential("prod-srv", "admin", secret)

    with pytest.raises(SystemExit) as e:
        main(["auth", "list"])
    assert e.value.code == 0

    captured = capsys.readouterr()
    assert secret not in captured.out
    assert "admin@prod-srv:22" in captured.out
