import pytest

from notes import tokens
from notes.api import create_app


@pytest.fixture
def api(tmp_path, monkeypatch):
    """The app with two users. api.log collects the log, api.tokens has one token per user."""
    monkeypatch.setenv("TOKEN_FILE", str(tmp_path / "tokens.json"))
    log = []
    app = create_app(str(tmp_path / "notes.db"), log.append)
    app.log, app.tokens = log, {user: tokens.add(user, 1) for user in ("mia", "ben")}
    return app


@pytest.fixture
def call(api):
    client = api.test_client()

    def send(method, path, user="mia", **kwargs):
        return client.open(path, method=method, headers={"Authorization": "Bearer " + api.tokens[user]}, **kwargs)
    return send
