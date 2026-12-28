# DevSecOps pipeline

The app in this repository is boring on purpose: it saves notes. The interesting part is everything around it. Before a new version counts as good, it is searched for secrets and known vulnerabilities, packed into a locked-down container, attacked while it runs, and its log is checked for traces of an attack.

[![Pipeline](https://github.com/Hakimi404/devsecops-pipeline/actions/workflows/pipeline.yml/badge.svg)](https://github.com/Hakimi404/devsecops-pipeline/actions/workflows/pipeline.yml)

It goes with the path *DevSecOps Practitioner* on Codecademy. The code is written from scratch, and none of the course's files are in here.

## What happens on every push

| Step | Stops when | Done by |
|---|---|---|
| Tests | the app or a check is broken | pytest |
| Secrets | a password, key or token is in the code or in an old commit | [secret_scan.py](checks/secret_scan.py) |
| Security rules | the Dockerfile, Kubernetes files or workflows are not safe | [policy.py](checks/policy.py) |
| Static analysis | the code has a risky pattern | Bandit |
| Python packages | a package has a known vulnerability | pip-audit |
| Container image | it has a serious vulnerability that can be fixed | Syft, Grype and [vulnerability_gate.py](checks/vulnerability_gate.py) |
| Attack on the running container | one of eleven attacks or basic checks fails | [live_test.py](checks/live_test.py) |
| Log | normal use looks like an attack | [detect.py](checks/detect.py) |

It also runs every Monday, even if nobody touched the code. A package that was fine last week can have a known hole today.

## Try it

Python 3.12 or newer:

```
pip install --require-hashes -r requirements-dev.txt
pytest
python -m notes.tokens add mia
waitress-serve --listen=127.0.0.1:8000 --call notes.api:create_app
```

| Request | What it does |
|---|---|
| `GET /notes?search=milk` | Lists your notes, with an optional search |
| `POST /notes` | Adds a note: `{"text": "buy milk"}` |
| `PUT /notes/1` | Changes a note |
| `DELETE /notes/1` | Deletes a note |

Every request needs the header `Authorization: Bearer TOKEN`. Then attack your own server, with the token from above:

```
python -m checks.live_test http://127.0.0.1:8000 TOKEN
```

## Decisions

- **Tokens expire after a year at the latest.** Only their hashes are stored. A user can have two at once, so an old token can be replaced without a break.
- **Someone else's note looks like no note.** Both give the same 404, so nobody can find out which numbers exist.
- **At most 120 requests per minute** for each user, and for each address without a valid token. `REQUESTS_PER_MINUTE` changes it.
- **The log knows who did what**, but never contains tokens or the text of a note.
- **Everything is pinned:** packages with hashes, the base image with a digest, and GitHub actions with a commit. A changed package or action cannot slip in.
- **A vulnerability without a fix does not stop the release.** It is reported, but waiting would not make anyone safer. Every other exception needs a reason and an end date.
- **The container** has no root user, no extra rights and a read-only file system.

## First result

The first run on GitHub, on 26 December 2026, passed. Grype listed 228 findings in the image. That sounds terrible, but none of them was high or critical with a fix available. The live test had ten checks that day, and the container passed all of them. The eleventh, too many requests, came later.

## Limits

- The Kubernetes files are checked against the rules, but they have never run in a real cluster.
- The secret scanner only knows common formats. A password in a normal sentence stays hidden from it.
- The limits for attack detection (for example 10 wrong tokens or 50 refused requests in 5 minutes) are guesses, not measured values.
- The request limit is counted inside one process. With several copies of the app, each one counts for itself.
- The app itself does not use HTTPS. Put it behind a proxy that does.
