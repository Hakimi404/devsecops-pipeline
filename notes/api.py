"""A small notes API. Every user sees only their own notes.

waitress-serve --listen=127.0.0.1:8000 --call notes.api:create_app
"""

import json
import os
import sqlite3
import sys
from datetime import datetime, timezone

from flask import Flask, g, jsonify, request
from werkzeug.exceptions import HTTPException

from notes.limits import RateLimit
from notes.tokens import find_user

MAX_LENGTH = 2000
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def write_log(event):
    print(json.dumps(event), file=sys.stdout, flush=True)


def create_app(database=None, log=write_log):
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
    path = database or os.environ.get("DATABASE", "notes.db")
    limit = RateLimit(int(os.environ.get("REQUESTS_PER_MINUTE", "120")))

    def db():
        if "db" not in g:
            g.db = sqlite3.connect(path)
            g.db.execute("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, user TEXT NOT NULL, text TEXT NOT NULL)")
        return g.db

    @app.teardown_appcontext
    def close(_):
        if "db" in g:
            g.pop("db").close()

    @app.before_request
    def check_token():
        g.user = None
        if request.path == "/health":
            return None
        kind, _, token = request.headers.get("Authorization", "").partition(" ")
        g.user = find_user(token) if kind == "Bearer" and token else None
        # Known users are counted by name, because many of them can share one address behind a proxy
        seconds = limit.wait(("user", g.user) if g.user else ("address", request.remote_addr))
        if seconds:
            return jsonify(error="Too many requests"), 429, {"Retry-After": str(seconds)}
        return None if g.user else (jsonify(error="A valid token is needed"), 401)

    @app.after_request
    def finish(response):
        response.headers.update(HEADERS)
        # The log says who did what, but never contains tokens or the text of a note
        log({"time": datetime.now(timezone.utc).isoformat(timespec="seconds"), "ip": request.remote_addr,
             "user": g.get("user"), "method": request.method, "path": request.path, "status": response.status_code})
        return response

    @app.errorhandler(HTTPException)
    def http_error(error):
        return jsonify(error=error.name), error.code

    @app.get("/health")
    def health():
        return jsonify(status="ok")

    @app.get("/notes")
    def list_notes():
        # instr() instead of LIKE, so that % and _ in a search are normal characters
        rows = db().execute("SELECT id, text FROM notes WHERE user = ? AND instr(lower(text), lower(?)) ORDER BY id",
                            (g.user, request.args.get("search", "")))
        return jsonify([{"id": row[0], "text": row[1]} for row in rows])

    def read_text():
        """The text that was sent, or None if it is missing, empty or too long."""
        data = request.get_json()
        text = data.get("text") if isinstance(data, dict) else None
        return text.strip() if isinstance(text, str) and 0 < len(text.strip()) <= MAX_LENGTH else None

    def bad_text():
        return jsonify(error="text must have 1 to {0} characters".format(MAX_LENGTH)), 400

    @app.post("/notes")
    def add_note():
        text = read_text()
        if text is None:
            return bad_text()
        with db() as connection:
            note = connection.execute("INSERT INTO notes (user, text) VALUES (?, ?)", (g.user, text)).lastrowid
        return jsonify(id=note, text=text), 201

    @app.put("/notes/<int:note>")
    def edit_note(note):
        text = read_text()
        if text is None:
            return bad_text()
        with db() as connection:
            found = connection.execute("UPDATE notes SET text = ? WHERE id = ? AND user = ?", (text, note, g.user)).rowcount
        return jsonify(id=note, text=text) if found else (jsonify(error="Not Found"), 404)

    @app.delete("/notes/<int:note>")
    def delete_note(note):
        with db() as connection:
            found = connection.execute("DELETE FROM notes WHERE id = ? AND user = ?", (note, g.user)).rowcount
        # The same answer for "does not exist" and "belongs to someone else"
        return ("", 204) if found else (jsonify(error="Not Found"), 404)

    return app
