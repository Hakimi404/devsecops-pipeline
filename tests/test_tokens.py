from datetime import datetime, timedelta, timezone

import pytest

from notes import tokens

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def file(tmp_path, monkeypatch):
    monkeypatch.setenv("TOKEN_FILE", str(tmp_path / "tokens.json"))


def test_token_works_until_it_expires():
    token = tokens.add("mia", 30, NOW)
    assert tokens.find_user(token, NOW + timedelta(days=29)) == "mia"
    assert tokens.find_user(token, NOW + timedelta(days=31)) is None
    assert tokens.find_user("wrong", NOW) is None


def test_token_itself_is_not_stored():
    assert tokens.add("mia", 30) not in tokens.token_file().read_text()


def test_rotation_has_no_gap():
    old, new = tokens.add("mia", 30, NOW), tokens.add("mia", 30, NOW)
    assert tokens.find_user(old, NOW) == tokens.find_user(new, NOW) == "mia"
    assert tokens.revoke(tokens.load()[0]["id"])
    assert tokens.find_user(old, NOW) is None and tokens.find_user(new, NOW) == "mia"
    assert not tokens.revoke("unknown")


def test_clean_removes_only_expired_tokens():
    tokens.add("mia", 1, NOW)
    valid = tokens.add("ben", 30, NOW)
    assert tokens.clean(NOW + timedelta(days=2)) == 1
    assert tokens.find_user(valid, NOW + timedelta(days=2)) == "ben" and len(tokens.load()) == 1
