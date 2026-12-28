"""Attacks a running notes API from outside, like a very small penetration test.

python -m checks.live_test http://127.0.0.1:8000 TOKEN

Only use it against your own server.
"""

import json
import sys
import urllib.error
import urllib.parse
import urllib.request


def call(base, path, token=None, method="GET", body=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(base + path, method=method, headers=headers, data=body)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:  # nosec B310
            return response.status, response.headers, response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.headers, error.read().decode()


def run(base, token):
    """All tests as (name, passed)."""
    marker = "live test"
    status, _, answer = call(base, "/notes", token, "POST", json.dumps({"text": marker}).encode())
    if status != 201:
        raise SystemExit("Could not add a note (status {0}). Is the token right and still valid?".format(status))
    note = json.loads(answer)
    injection = urllib.parse.quote("nothing' OR '1'='1")
    status, headers, _ = call(base, "/health")
    bad_json = call(base, "/notes", token, "POST", b"{")
    results = [
        ("server answers", status == 200),
        ("no access without a token", call(base, "/notes")[0] == 401),
        ("no access with a wrong token", call(base, "/notes", "wrong")[0] == 401),
        ("access with a valid token", marker in call(base, "/notes", token)[2]),
        ("SQL injection finds nothing", json.loads(call(base, "/notes?search=" + injection, token)[2]) == []),
        ("large requests are refused", call(base, "/notes", token, "POST", b'{"text": "' + b"a" * 20000 + b'"}')[0] == 413),
        ("errors do not show code", bad_json[0] == 400 and "Traceback" not in bad_json[2]),
        ("security headers are set", headers.get("X-Content-Type-Options") == "nosniff" and "Content-Security-Policy" in headers),
        ("server name is hidden", not headers.get("Server")),
        ("own note can be deleted", call(base, "/notes/{0}".format(note["id"]), token, "DELETE")[0] == 204),
        # Last, because after this the token has to wait for up to a minute
        ("too many requests are refused", any(call(base, "/notes", token)[0] == 429 for _ in range(300))),
    ]
    return results


if __name__ == "__main__":
    if len(sys.argv) != 3 or not sys.argv[1].startswith(("http://", "https://")):
        sys.exit(__doc__)
    outcome = run(sys.argv[1].rstrip("/"), sys.argv[2])
    for name, passed in outcome:
        print("{0}  {1}".format("ok  " if passed else "FAIL", name))
    sys.exit(0 if all(passed for _, passed in outcome) else 1)
