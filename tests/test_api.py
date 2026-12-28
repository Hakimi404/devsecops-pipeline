import json
import threading

import pytest
from waitress.server import create_server

from checks.detect import detect, read_events
from checks.live_test import run
from notes.limits import RateLimit


def test_users_see_only_their_own_notes(call):
    note = call("POST", "/notes", json={"text": "secret plan"}).json["id"]
    assert call("GET", "/notes", "ben").json == []
    assert call("DELETE", "/notes/{0}".format(note), "ben").status_code == 404
    assert call("GET", "/notes").json == [{"id": note, "text": "secret plan"}]
    assert call("DELETE", "/notes/{0}".format(note)).status_code == 204


def test_only_the_owner_can_edit_a_note(call):
    note = call("POST", "/notes", json={"text": "buy milk"}).json["id"]
    path = "/notes/{0}".format(note)
    assert call("PUT", path, "ben", json={"text": "hacked"}).status_code == 404
    assert call("PUT", path, json={"text": ""}).status_code == 400
    assert call("GET", "/notes").json == [{"id": note, "text": "buy milk"}]
    assert call("PUT", path, json={"text": " buy oat milk "}).json == {"id": note, "text": "buy oat milk"}
    assert call("GET", "/notes").json == [{"id": note, "text": "buy oat milk"}]


def test_search_treats_special_characters_as_text(call):
    for text in ("100% done", "it's late"):
        call("POST", "/notes", json={"text": text})
    assert [n["text"] for n in call("GET", "/notes?search=%25").json] == ["100% done"]
    assert [n["text"] for n in call("GET", "/notes", query_string={"search": "IT'S"}).json] == ["it's late"]
    assert call("GET", "/notes", query_string={"search": "' OR 1=1 --"}).json == []


@pytest.mark.parametrize("body", [{}, {"text": " "}, {"text": 5}, {"text": "a" * 2001}, ["text"]])
def test_bad_notes_are_refused(call, body):
    assert call("POST", "/notes", json=body).status_code == 400


def test_log_has_no_tokens_and_no_note_texts(api, call):
    call("POST", "/notes", json={"text": "my diary"})
    api.test_client().get("/notes", headers={"Authorization": "Bearer wrong-token"})
    assert [(e["user"], e["status"]) for e in api.log] == [("mia", 201), (None, 401)]
    assert not any(word in str(api.log) for word in ("diary", "wrong-token", api.tokens["mia"]))


@pytest.fixture
def server(api):
    server = create_server(api, host="127.0.0.1", port=0, ident="")
    threading.Thread(target=server.run, daemon=True).start()
    yield "http://127.0.0.1:{0}".format(server.effective_port)
    server.close()


def test_live_test_passes_and_does_not_look_like_an_attack(api, server):
    results = run(server, api.tokens["mia"])
    assert [name for name, passed in results if not passed] == []
    assert detect(read_events(json.dumps(event) for event in api.log)) == []


def test_live_test_with_a_wrong_token_says_what_is_wrong(server):
    with pytest.raises(SystemExit, match="Is the token right"):
        run(server, "wrong")


def test_one_user_cannot_flood_the_api(api, call):
    assert [call("GET", "/notes").status_code for _ in range(121)] == [200] * 120 + [429]
    assert call("GET", "/notes", "ben").status_code == 200
    assert api.test_client().get("/health").status_code == 200


def test_limit_ends_after_the_period():
    now = [0]
    limit = RateLimit(2, seconds=60, clock=lambda: now[0])
    assert [limit.wait("mia") for _ in range(3)] == [0, 0, 60]
    now[0] = 45
    assert limit.wait("mia") == 15 and limit.wait("ben") == 0
    now[0] = 60
    assert limit.wait("mia") == 0
