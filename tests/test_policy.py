import json

import pytest

from safe_ssh import cli
from safe_ssh.policy import check_command_safety

# CLI テスト用の fixture（env）と補助関数は test_cli.py のものを再利用する
from tests.test_cli import env, run_cli, setup_auth  # noqa: F401


@pytest.mark.parametrize("cmd", [
    "echo hi",
    "ls -la",
    "cat /etc/hosts",
    "rm file.txt",
    "rm -rf /tmp/build",
    "rm -rf ./node_modules",
    "rm -r ~/old_dir",
    "docker run --rm -it ubuntu bash",
    "echo 'rm -rf /'",
    "ls | grep foo && echo done",
    "dd if=/dev/zero of=/tmp/test.img bs=1M count=1",
    "echo shutdown",
    "systemctl status sshd",
    "",
])
def test_safe_commands(cmd):
    assert check_command_safety(cmd) == (True, None)


@pytest.mark.parametrize("cmd", [
    "rm -rf /",
    "rm -rf /*",
    "rm -fr /",
    "rm -r /",
    "rm -rf ~",
    "rm -rf $HOME",
    "rm -rf ..",
    "rm -rf --no-preserve-root /",
    "rm --recursive --force /",
    "sudo rm -rf /",
    "sudo -u root rm -rf /",
    "/bin/rm -rf /",
    "mkfs.ext4 /dev/sda1",
    "mkfs /dev/sdb",
    "fdisk /dev/sda",
    "dd if=/dev/zero of=/dev/sda bs=1M",
    "dd if=/dev/urandom of=/dev/nvme0n1",
    "echo x > /dev/sda",
    "shutdown -h now",
    "reboot",
    "poweroff",
    "halt",
    "init 0",
    "sudo shutdown now",
    "echo a; rm -rf /",
    "echo a && rm -rf /*",
    "false || reboot",
    "ls | rm -rf /",
    "echo a\nrm -rf /",
    "bash -c 'rm -rf /'",
    "sh -c \"echo ok; shutdown now\"",
    ":(){ :|:& };:",
    "FOO=1 rm -rf /",
])
def test_dangerous_commands(cmd):
    safe, reason = check_command_safety(cmd)
    assert safe is False
    assert reason


def test_cli_blocks_dangerous(mock_ssh_server, capsys):
    info = mock_ssh_server
    setup_auth(info)
    capsys.readouterr()
    assert run_cli(["run", info.host, "--", "rm", "-rf", "/"]) == 2
    err = capsys.readouterr().err
    assert "[SECURITY BLOCKED]" in err
    assert "--danger-force" in err


def test_cli_blocks_dangerous_json(mock_ssh_server, capsys):
    info = mock_ssh_server
    setup_auth(info)
    capsys.readouterr()
    assert run_cli(["run", info.host, "--json", "--", "rm -rf /"]) == 2
    d = json.loads(capsys.readouterr().out)
    assert d["exit_code"] == 2
    assert "[SECURITY BLOCKED]" in d["error"]


def test_cli_block_does_not_connect(monkeypatch, capsys):
    def boom(args):
        raise AssertionError("接続してはいけない")
    monkeypatch.setattr(cli, "_make_client", boom)
    assert run_cli(["run", "h", "-u", "u", "--", "shutdown", "-h", "now"]) == 2


def test_cli_danger_force_bypasses(mock_ssh_server, capsys):
    info = mock_ssh_server
    setup_auth(info)
    capsys.readouterr()
    # 危険判定になるコマンドを実行まで通す（モックは未知コマンドを 127 で返す）
    assert run_cli(["run", info.host, "--danger-force", "--", "reboot"]) == 127
    assert "SECURITY BLOCKED" not in capsys.readouterr().err


def test_cli_danger_force_with_safe_command(mock_ssh_server, capsys):
    info = mock_ssh_server
    setup_auth(info)
    capsys.readouterr()
    assert run_cli(["run", info.host, "--danger-force", "--", "exit", "0"]) == 0
