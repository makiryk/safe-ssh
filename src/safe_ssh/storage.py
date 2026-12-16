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
    # 再登録（auth set）で昇格の設定が消えないよう引き継ぐ
    old = data["hosts"].get(host) or {}
    for k in ("elevate_command", "elevate_prompt_pattern",
              "elevate_fail_pattern", "elevated_prompt_pattern", "allow_danger_force"):
        if k in old:
            entry[k] = old[k]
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


def set_danger_allowed(host: str, allowed: bool) -> None:
    """危険コマンドの検査を外せるホストかどうかを保存する（既定は不可）。"""
    data = _load()
    entry = data["hosts"].get(host)
    if entry is None:
        raise KeyError(host)
    if allowed:
        entry["allow_danger_force"] = True
    else:
        entry.pop("allow_danger_force", None)
    _save(data)


def is_danger_allowed(host: str) -> bool:
    return (get_host_config(host) or {}).get("allow_danger_force") is True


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


# --- 管理者への昇格（ネットワーク機器の administrator / enable 等）---

DEFAULT_ELEVATE_COMMAND = "administrator"
DEFAULT_ELEVATE_PROMPT = r"[Pp]assword:\s*$"
_ELEVATE_FIELDS = ("elevate_command", "elevate_prompt_pattern",
                   "elevate_fail_pattern", "elevated_prompt_pattern")


def _elevate_key(host: str) -> str:
    # ログイン用（user@host）と衝突しない別キー。機器の管理者パスワードはホストに 1 つ。
    return f"elevate:{host}"


def set_elevate(host: str, secret: str, command: str = DEFAULT_ELEVATE_COMMAND,
                prompt_pattern: str | None = None, fail_pattern: str | None = None,
                elevated_prompt_pattern: str | None = None) -> None:
    """昇格用パスワードを keyring に、昇格の手順（値を含まない）を設定 JSON に保存する。"""
    data = _load()
    entry = data["hosts"].get(host)
    if entry is None:
        raise KeyError(host)
    for k in _ELEVATE_FIELDS:
        entry.pop(k, None)
    entry["elevate_command"] = command or DEFAULT_ELEVATE_COMMAND
    if prompt_pattern:
        entry["elevate_prompt_pattern"] = prompt_pattern
    if fail_pattern:
        entry["elevate_fail_pattern"] = fail_pattern
    if elevated_prompt_pattern:
        entry["elevated_prompt_pattern"] = elevated_prompt_pattern
    keyring.set_password(SERVICE_NAME, _elevate_key(host), secret)
    _save(data)


def get_elevate_credential(host: str) -> str | None:
    return keyring.get_password(SERVICE_NAME, _elevate_key(host))


def delete_elevate(host: str) -> bool:
    """昇格用パスワードと昇格の設定を消す。どちらかを消せたら True。"""
    removed = False
    try:
        keyring.delete_password(SERVICE_NAME, _elevate_key(host))
        removed = True
    except PasswordDeleteError:
        pass
    data = _load()
    entry = data["hosts"].get(host)
    if entry and any(k in entry for k in _ELEVATE_FIELDS):
        for k in _ELEVATE_FIELDS:
            entry.pop(k, None)
        _save(data)
        removed = True
    return removed


def has_elevate(cfg: dict | None) -> bool:
    """ホスト設定に昇格が登録されているか（値は読まない）。"""
    return bool(cfg and cfg.get("elevate_command"))
