"""資格情報（keyring）とホストメタデータ（JSON）の管理。

パスワード・パスフレーズ本体は OS のセキュアストレージにのみ保存し、
設定 JSON にはホスト名・ユーザー名・ポート・鍵パス等のメタデータだけを保存する。
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import keyring
from keyring.errors import PasswordDeleteError

SERVICE_NAME = "safe-ssh"
CONFIG_ENV = "SAFE_SSH_CONFIG"

# 設定パスの上書き用（None なら環境変数 → ~/.safe-ssh/config.json）
CONFIG_PATH: Path | None = None


def get_config_path() -> Path:
    if CONFIG_PATH is not None:
        return Path(CONFIG_PATH)
    env = os.environ.get(CONFIG_ENV)
    if env:
        return Path(env)
    return Path.home() / ".safe-ssh" / "config.json"


def _load() -> dict:
    path = get_config_path()
    if not path.exists():
        return {"hosts": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {"hosts": {}}
    if not isinstance(data, dict) or not isinstance(data.get("hosts"), dict):
        return {"hosts": {}}
    return data


def _save(data: dict) -> None:
    path = get_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def _key(host: str, username: str) -> str:
    return f"{username}@{host}"


def save_host_config(host: str, user: str, port: int = 22, key_path: str | None = None,
                     shell_mode: bool = False, prompt_pattern: str | None = None) -> None:
    data = _load()
    entry = {"host": host, "user": user, "port": port, "key_path": key_path}
    # 後方互換のため、既定値のときは追加キーを保存しない
    if shell_mode:
        entry["shell_mode"] = True
    if prompt_pattern:
        entry["prompt_pattern"] = prompt_pattern
    data["hosts"][host] = entry
    _save(data)


def get_host_config(host: str) -> dict | None:
    cfg = _load()["hosts"].get(host)
    return dict(cfg) if cfg else None


def delete_host_config(host: str) -> bool:
    data = _load()
    if host in data.get("hosts", {}):
        del data["hosts"][host]
        _save(data)
        return True
    return False


def list_hosts() -> list[dict]:
    return [dict(v) for v in _load()["hosts"].values()]


def set_credential(host: str, username: str, secret: str) -> None:
    keyring.set_password(SERVICE_NAME, _key(host, username), secret)


def get_credential(host: str, username: str | None = None) -> str | None:
    if username is None:
        cfg = get_host_config(host)
        if not cfg or not cfg.get("user"):
            return None
        username = cfg["user"]
    return keyring.get_password(SERVICE_NAME, _key(host, username))


def delete_credential(host: str, username: str) -> bool:
    try:
        keyring.delete_password(SERVICE_NAME, _key(host, username))
    except PasswordDeleteError:
        return False
    return True
