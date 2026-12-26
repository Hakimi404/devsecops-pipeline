import threading

import pytest
from waitress.server import create_server

from checks.live_test import run


def test_users_see_only_their_own_notes(call):
    note = call("POST", "/notes", json={"text": "secret plan"}).json["id"]
    assert call("GET", "/notes", "ben").json == []
    assert call("DELETE", "/notes/{0}".format(note), "ben").status_code == 404
    assert call("GET", "/notes").json == [{"id": note, "text": "secret plan"}]
    assert call("DELETE", "/notes/{0}".format(note)).status_code == 204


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


def test_live_test_passes_against_a_real_server(api):
    server = create_server(api, host="127.0.0.1", port=0, ident="")
    threading.Thread(target=server.run, daemon=True).start()
    try:
        results = run("http://127.0.0.1:{0}".format(server.effective_port), api.tokens["mia"])
    finally:
        server.close()
    assert [name for name, passed in results if not passed] == []
