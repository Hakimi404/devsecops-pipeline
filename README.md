# DevSecOps pipeline

A small notes API and everything needed to deliver it safely: automatic security checks, a hardened container, Kubernetes rules, a test that attacks the running app, and a program that finds attacks in its log.

[![Pipeline](https://github.com/Hakimi404/devsecops-pipeline/actions/workflows/pipeline.yml/badge.svg)](https://github.com/Hakimi404/devsecops-pipeline/actions/workflows/pipeline.yml)

I built it alongside Codecademy's path *DevSecOps Practitioner*. The code is written from scratch and does not contain the course's files.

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

The pipeline also runs every Monday, because new vulnerabilities appear without any change in the code.

## Try it

Python 3.12 or newer:

```
pip install --require-hashes -r requirements-dev.txt
pytest
python -m notes.tokens add mia
waitress-serve --listen=127.0.0.1:8000 --call notes.api:create_app
```

Then attack your own server, with the token from above:

```
python -m checks.live_test http://127.0.0.1:8000 TOKEN
```

## Decisions

- **Tokens:** only hashes are stored and every token expires. A user can have two at once, so a token can be changed without a break.
- **At most 120 requests per minute** for each user, and for each address without a valid token. `REQUESTS_PER_MINUTE` changes it.
- **The log** says who did what, but never contains tokens or notes.
- **Everything is pinned:** packages with hashes, the base image with a digest, and GitHub actions with a commit. A changed package or action cannot slip in.
- **Vulnerabilities without a fix are only reported.** Stopping the release would not make anyone safer. An exception for a finding needs a reason and an end date.
- **The container** has no root user, no extra rights and a read-only file system.

## First result

On 26 December 2026 the first run on GitHub passed. The container passed all ten live checks. Grype listed 228 findings in the image, but none of them was high or critical with a fix available.

## Limits

- The Kubernetes files are checked against the rules, but have never run in a real cluster.
- The secret scanner only knows common formats.
- The limits for attack detection (for example 10 wrong tokens in 5 minutes) are estimates, not measured values.
- The request limit is counted inside one process. With several copies of the app, each one counts for itself.
- The app itself does not use HTTPS. Put it behind a proxy that does.
