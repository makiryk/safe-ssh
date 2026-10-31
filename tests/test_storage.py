import json

import pytest
from keyring.errors import PasswordDeleteError

from safe_ssh import storage
from safe_ssh.masking import mask_secrets


@pytest.fixture
def fake_keyring(monkeypatch, tmp_path):
    store = {}

    def set_pw(service, key, secret):
        store[(service, key)] = secret

    def get_pw(service, key):
        return store.get((service, key))

    def del_pw(service, key):
        if (service, key) not in store:
            raise PasswordDeleteError("not found")
        del store[(service, key)]

    monkeypatch.setattr(storage.keyring, "set_password", set_pw)
    monkeypatch.setattr(storage.keyring, "get_password", get_pw)
    monkeypatch.setattr(storage.keyring, "delete_password", del_pw)
    monkeypatch.setattr(storage, "CONFIG_PATH", tmp_path / "sub" / "config.json")
    return store


def test_credential_roundtrip(fake_keyring):
    storage.set_credential("h1", "alice", "s3cret")
    assert fake_keyring[("safe-ssh", "alice@h1")] == "s3cret"
    assert storage.get_credential("h1", "alice") == "s3cret"
    assert storage.delete_credential("h1", "alice") is True
    assert storage.get_credential("h1", "alice") is None
    assert storage.delete_credential("h1", "alice") is False


def test_get_credential_resolves_user_from_config(fake_keyring):
    storage.save_host_config("h1", "alice")
    storage.set_credential("h1", "alice", "pw")
    assert storage.get_credential("h1") == "pw"
    assert storage.get_credential("unknown") is None


def test_host_config_has_no_secret(fake_keyring):
    storage.save_host_config("h1", "alice", port=2222, key_path="/k")
    storage.set_credential("h1", "alice", "TOPSECRET")
    text = storage.get_config_path().read_text(encoding="utf-8")
    assert "TOPSECRET" not in text
    assert json.loads(text)["hosts"]["h1"] == {
        "host": "h1", "user": "alice", "port": 2222, "key_path": "/k"}
    assert storage.get_host_config("h1")["port"] == 2222
    assert storage.get_host_config("nope") is None
    storage.save_host_config("h2", "bob")
    assert {h["host"] for h in storage.list_hosts()} == {"h1", "h2"}


def test_list_hosts_empty(fake_keyring):
    assert storage.list_hosts() == []


def test_mask_secrets():
    key = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"
    out = mask_secrets(f"pw=hunter2 and hunter2x\n{key}\nend", ["hunter2", ""])
    assert "hunter2" not in out
    assert "abc" not in out
    assert out.count("[REDACTED]") == 3
    assert mask_secrets("", ["x"]) == ""
