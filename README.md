# soc-log-analyzer

A zero-dependency Python 3.13 CLI tool that parses SSH `auth.log` files, detects suspicious authentication patterns in a sliding time window, and outputs JSON alerts tagged with MITRE ATT&CK technique IDs.

## Detection Rules

| Rule | Severity | MITRE ATT&CK | Trigger |
| --- | --- | --- | --- |
| `SSH_BRUTE_FORCE` | `HIGH` | `T1110.001` | 5+ failed SSH password logins from one IP within 120 seconds |
| `SSH_PASSWORD_SPRAYING` | `MEDIUM` | `T1110.003` | 3+ distinct usernames targeted by one IP within 120 seconds |
| `POST_BRUTE_FORCE_SUCCESS` | `CRITICAL` | `T1078` | Successful SSH login from an IP following 5+ recent failures |

## Security & Design Highlights

- **Zero runtime third-party dependencies:** Uses only the Python standard library (`re`, `ipaddress`, `argparse`, `json`, `datetime`).
- **Multi-stage Docker build:** Keeps `pytest` isolated in the `test` stage so test dependencies never ship in the `runtime` image.
- **Least-privilege container:** Runs as non-root `appuser` with `pip` uninstalled from the final runtime layer to shrink the attack surface.
- **Input validation:** Parses ISO-8601 and BSD syslog timestamps, supports IPv4/IPv6 via `ipaddress`, and safely ignores malformed lines or invalid IPs.
- **Automated CI gates:** GitHub Actions runs `pytest`, verifies a non-zero UID, checks that `pip` is absent, validates CLI alert output, and fails on fixable `HIGH`/`CRITICAL` CVEs with Trivy.

## Run with Docker

Build and run unit tests:

```bash
docker build --target test -t soc-log-analyzer:test .
docker run --rm soc-log-analyzer:test

## Author & AI-Assisted Development

Maintained by **Luha** ([@Nurulluha](https://github.com/Nurulluha)) — original repository: [`Nurulluha/soc-log-analyzer`](https://github.com/Nurulluha/soc-log-analyzer).

AI assistance was used for brainstorming, pipeline drafting, and troubleshooting. Every command, container hardening decision, and CI gate was reviewed, executed, and verified before merging via pull request:
- Verified multi-stage Docker isolation (`pytest` isolated to `test`; `pip` removed and non-root `appuser` enforced in `runtime`).
- Pinned Trivy in the declarative `Jenkinsfile` and used single-quoted `sh` blocks so environment variables are read by the shell rather than Groovy string interpolation.
- Confirmed automated GitHub Actions checks passed on PR #1 prior to merging into `main`.

© 2026 Luha. If you reference or adapt this project, please credit the original author and repository.
