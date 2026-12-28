from datetime import date, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from checks.detect import detect, read_events
from checks.policy import check_all, check_dockerfile, check_kubernetes, check_workflow
from checks.secret_scan import scan_history, scan_text
from checks.vulnerability_gate import decide

ROOT = Path(__file__).parent.parent


# Secrets. The examples are put together here, so that the scanner does not find this file.
@pytest.mark.parametrize("line, kind", [
    ("-----BEGIN RSA " + "PRIVATE KEY-----", "private key"),
    ("key = " + "AKIA" + "ABCDEFGHIJKLMNOP", "AWS key"),
    ("ghp_" + "a1B2" * 9, "GitHub token"),
    ("glpat-" + "a1B2" * 5, "GitLab token"),
    ("npm_" + "a1B2" * 9, "npm token"),
    ("xoxb-" + "1234567890-" * 2 + "aBcDeF", "Slack token"),
    ("sk_live_" + "a1B2" * 6, "Stripe key"),
    ("sk-ant-" + "a1B2" * 6, "AI service key"),
    ("pypi-" + "a1B2" * 13, "PyPI token"),
    ("postgres://admin" + ":hunter2@db/notes", "password in a link"),
    ("password = " + "'x7Kq9!mZp2Rt5w'", "hard-coded secret"),
])
def test_secret_is_found(line, kind):
    assert scan_text("first line\n" + line) == [(2, kind)]


@pytest.mark.parametrize("line", ["password = input()", "token = 'aaaaaaaaaaaaaaaa'", "https://example.com/a@b",
                                  "password = " + "'x7Kq9!mZp2Rt5w'  # not-a-secret"])
def test_harmless_line_is_ignored(line):
    assert scan_text(line) == []


def test_deleted_secret_is_found_in_the_history():
    key = "AKIA" + "ABCDEFGHIJKLMNOP"
    log = "\n".join(["commit 2222222222", "--- a/app.py", "+++ b/app.py", "-key = " + key, "+key = load()",
                     "commit 1111111111", "--- /dev/null", "+++ b/app.py", "+key = " + key])
    assert scan_history(log) == [("11111111", "app.py", "AWS key")]


# Rules
def test_this_repository_follows_its_own_rules():
    assert check_all(ROOT) == []


def test_bad_dockerfile():
    problems = list(check_dockerfile("FROM python:3.13\nADD . /srv\nENV API_KEY=abc\n"))
    assert len(problems) == 4 and "runs as root" in problems[-1]


@pytest.mark.parametrize("line, allowed", [("ENV A=1 DB_PASSWORD=x", False), ("ARG TOKEN", False), ("ENV TOKEN abc", False),
                                           ("ENV TOKEN_FILE=/run/secrets/tokens.json", True)])
def test_secrets_in_the_image(line, allowed):
    assert (list(check_dockerfile("FROM a@sha256:b\nUSER app\n" + line)) == []) is allowed


def test_last_stage_needs_its_own_user():
    pinned = "FROM python@sha256:abc"
    assert list(check_dockerfile(pinned + " AS build\nUSER app\n" + pinned + "\n")) == ["the container runs as root"]
    assert list(check_dockerfile(pinned + " AS build\nFROM build\nUSER app\n")) == []


def break_deployment(change):
    documents = list(yaml.safe_load_all((ROOT / "deploy" / "notes.yml").read_text()))
    pod = documents[0]["spec"]["template"]["spec"]
    change(pod, pod["containers"][0])
    return list(check_kubernetes(documents))


@pytest.mark.parametrize("change, message", [
    (lambda pod, c: pod.pop("automountServiceAccountToken"), "automountServiceAccountToken"),
    (lambda pod, c: pod.update(hostNetwork=True), "hostNetwork"),
    (lambda pod, c: pod["volumes"].append({"name": "x", "hostPath": {"path": "/"}}), "hostPath"),
    (lambda pod, c: pod["securityContext"].pop("runAsNonRoot"), "runAsNonRoot"),
    (lambda pod, c: pod["securityContext"].pop("seccompProfile"), "seccompProfile"),
    (lambda pod, c: c["securityContext"].update(privileged=True), "privileged"),
    (lambda pod, c: c["securityContext"].pop("capabilities"), "capabilities"),
    (lambda pod, c: c["resources"].pop("limits"), "limits"),
    (lambda pod, c: c.update(image="registry:5000/notes"), "fixed version"),
    (lambda pod, c: c.update(image="notes:latest"), "fixed version"),
    (lambda pod, c: c.update(env=[{"name": "DB_PASSWORD", "value": "abc"}]), "DB_PASSWORD"),
])
def test_every_kubernetes_rule(change, message):
    problems = break_deployment(change)
    assert len(problems) == 1 and message in problems[0]


def test_missing_network_policy():
    documents = [d for d in yaml.safe_load_all((ROOT / "deploy" / "notes.yml").read_text()) if d["kind"] != "NetworkPolicy"]
    assert list(check_kubernetes(documents)) == ["a NetworkPolicy is missing"]


def test_bad_workflow():
    workflow = yaml.safe_load("""
on: pull_request_target
jobs:
  test:
    steps:
      - uses: actions/checkout@v4
      - run: echo "${{ github.event.pull_request.title }}"
""")
    assert len(list(check_workflow(workflow))) == 4


# Vulnerabilities
def finding(id="CVE-1", severity="High", state="fixed"):
    return {"vulnerability": {"id": id, "severity": severity, "fix": {"state": state}}, "artifact": {"name": "flask", "version": "1.0"}}


def test_only_serious_and_fixable_findings_stop_the_release():
    report = {"matches": [finding(), finding("CVE-2", "Low"), finding("CVE-3", "Critical", "not-fixed")]}
    stop, report_only, _ = decide(report)
    assert [f[0] for f in stop] == ["CVE-1"] and [f[0] for f in report_only] == ["CVE-2", "CVE-3"]


def test_exceptions_need_a_reason_and_end():
    today, good = date(2026, 1, 15), {"id": "CVE-1", "reason": "not used", "until": date(2026, 1, 31)}
    report = {"matches": [finding()]}
    assert decide(report, [good], today)[0] == []
    for change in ({"until": date(2026, 1, 1)}, {"reason": ""}, {"until": None}):
        stop, _, messages = decide(report, [{**good, **change}], today)
        assert stop and messages


# Attacks
START = datetime(2026, 1, 1, 12)


def event(seconds, status=200, ip="10.0.0.1", user=None):
    return {"time": START + timedelta(seconds=seconds), "ip": ip, "user": user, "path": "/notes", "status": status}


def names(events):
    return [(name, who) for _, name, who in detect(events)]


def test_normal_use_gives_no_alert():
    assert names([event(i * 60, 401) for i in range(30)] + [event(1900 + i, user="mia") for i in range(50)]) == []


def test_guessing_tokens_and_then_getting_in():
    events = [event(i, 401) for i in range(12)] + [event(20, user="mia")]
    assert names(events) == [("many wrong tokens", "10.0.0.1"), ("valid token after many wrong ones", "mia from 10.0.0.1")]


def test_searching_for_hidden_notes():
    assert names([event(i, 404, user="ben") for i in range(25)]) == [("searching for hidden pages or notes", "10.0.0.1")]


def test_flooding_the_server():
    assert names([event(i, 429, user="ben") for i in range(49)]) == []
    assert names([event(i, 429, user="ben") for i in range(50)]) == [("flooding the server", "10.0.0.1")]


def test_one_token_used_from_many_addresses():
    events = [event(i, ip="10.0.0.{0}".format(i), user="mia") for i in range(3)]
    assert names(events) == [("one user from many addresses", "mia")]
    far_apart = [event(i * 600, ip="10.0.0.{0}".format(i), user="mia") for i in range(3)]
    assert names(far_apart) == []


def test_other_lines_in_the_log_are_skipped():
    good = '{"time": "2026-01-01T12:00:00+00:00", "ip": "::1", "user": null, "path": "/", "status": 200}'
    assert len(list(read_events(["Serving on http://0.0.0.0:8000", "5", "{}", good]))) == 1
