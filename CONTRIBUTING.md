# Contributing to Melissae

Thanks for helping the hive grow. This guide explains what we need, how the project is organised, and how to get a change merged.

**Discord**: [Join the server](https://discord.gg/RXWn85cnYm) — the best place to discuss ideas before opening a PR.
**Documentation**: [melissae-documentation.readthedocs.io](https://melissae-documentation.readthedocs.io)

---

## Ways to Contribute

| Area | Examples |
|------|----------|
| Honeypot modules | New protocols, CVE-specific decoys, better log parsing |
| Detection rules | New YAML rules in `rules/`, tuning scores and thresholds |
| Dashboard | React/Tailwind pages and components in `manager/dashboard/` |
| Inspektor AI | Skills, prompts and tools in `manager/inspektor/` |
| Documentation | README, this guide, the ReadTheDocs site |
| Bug reports | Reproducible issues with logs and steps |

## Roadmap

These are the open priorities for the next releases. Comment on (or open) an issue before starting one so work is not duplicated.

| Area | Task |
|------|------|
| Modules | Improve MQTT log parsing |
| Modules | New CVE modules |
| Modules | SNMP honeypot |
| Analysis | Behavioral clustering |
| Deception | Adaptive honeypot responses |
| Dashboard | Rules UI for scoring thresholds |

---

## Project Layout

| Path | What lives there |
|------|------------------|
| `manager/` | The hive: API (Flask), dashboard (React/Vite), scoring scripts, Inspektor, `melissae-manager.sh` |
| `manager/api/` | REST API used by the dashboard and sensors |
| `manager/scripts/` | Rule engine, threat intel, MQL search, log purge |
| `manager/dashboard/` | Web UI (`npm run dev` / `npm run build`) |
| `manager/inspektor/` | AI analyst: `skills/`, `prompts/`, `tools.py` |
| `sensor/` | Sensor daemon, `docker-compose.yml`, `melissae-sensor.sh` |
| `modules/` | One folder per honeypot module (Dockerfile, config, code) |
| `modules/shared/build/` | Tools that the images use to draw names, texts and settings while they are built |
| `rules/` | YAML detection rules (`MLSxxx.yml`) loaded by the rule engine |
| `tests/` | Automated tests, sample logs and rule events |

## Development Setup

Follow the [Quick Start](README.md#quick-start) to run a manager and at least one sensor. Use dedicated, isolated machines or VMs for sensors: they are meant to be attacked.

To iterate on the dashboard without rebuilding the containers:

```bash
cd manager/dashboard
npm install
npm run dev
```

The Vite dev server proxies `/api` to `http://localhost:5000`, so the API must be reachable there.

## Tests

Run the whole suite with one command. It only needs Docker, and starts its own temporary MongoDB:

```bash
./tests/run.sh
```

Arguments go to pytest, for example `./tests/run.sh -k MLS008` for a single rule.

| File | What it checks |
|------|----------------|
| `test_rules.py` | Every rule loads, triggers on its `match` events, stays silent on its `ignore` events (`rule_events.yml`), and names in its category exactly the decoys it can trigger on |
| `test_mql.py` | The rule engine and the dashboard search return the same results for a query |
| `test_scoring.py` | Scores, verdict thresholds and campaign boost |
| `test_log_parser.py` | The logs in `samples/` give the events listed in `expected_events.yml` |
| `test_passwords.py` | Usernames and passwords of each login attempt: parsing, forged lines, storage, campaigns, and no password in the external API or Inspektor |
| `test_population.py` | More than a hundred simulated sensors: no two alike, no invented value shared by all, one coherent story per sensor, no word that names the project |
| `test_databases.py` | The MySQL and Redis relays: logins, commands, limits, and what the parser makes of their logs |
| `test_api.py` | Pagination, filters and error codes, against a real MongoDB |
| `test_pipeline.py` | The path from the sample logs to the verdicts |
| `test_trusted_ips.py` | Trusted addresses get no alert, score, campaign or export, and invalid or too wide entries are refused |
| `test_api_tokens.py` | Tokens only read threats, attackers and campaigns, and stop working once revoked or expired |
| `test_sync.py` | External tools that ask for what changed miss nothing, even when scores change during the read |
| `test_network_operator.py` | Attackers get their country and AS, older ones are completed gradually, and the ip-api.com limit is respected |
| `test_webhook.py` | Notifications: one message per rule and IP, sensors down and back, retries, no burst after an outage, and neutralised attacker text in Discord, Slack and JSON |
| `test_stix_dates.py` | Each attacker keeps its creation date, used in STIX exports |
| `stix.test.mjs` | STIX exports keep the same IDs and dates, and an attacker is the same object in every export |
| `alertGroups.test.mjs` | The alert queue: alerts gathered by rule and by attacker, their order, and what each action changes |
| `test_sensor_update.py` | `update` and `restart` leave the modules running when an image cannot be built |

These tests start no decoy. Another command builds the real ones, visits each of them as an attacker would (login, command, file, exploit) and checks that the sensor reads every step in their logs:

```bash
./tests/decoys/run.sh                 # all the modules
./tests/decoys/run.sh ssh mysql       # some of them
NO_CACHE=1 ./tests/decoys/run.sh ssh  # with the packages of today
```

It runs on a copy of the repository, opens no port and gives the decoys no access to the internet, so it can run next to an installed sensor. The first build of `ssh`, `telnet` and `cve-2026-24061` takes a few minutes each.

GitHub Actions runs all this on every pull request, checks the shell scripts and builds the manager images. It also runs every night, because a new Ubuntu or Debian package can break a decoy without any change here. To run the last two checks locally:

```bash
git ls-files -z '*.sh' | xargs -0 docker run --rm -v "$PWD:/mnt:ro" koalaman/shellcheck:v0.12.0 -S warning
(cd manager && docker compose --profile inspektor build)
```

Never commit real attacker data. Use the documentation addresses `192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24`.

## Adding Things

### A honeypot module

1. Create `modules/<name>/` with its `Dockerfile` (and config if needed). The container writes its logs to a bind-mounted folder under `/host-logs/`.
2. Add the service to `sensor/docker-compose.yml` (container name `melissae_<name>`, dashes replaced by underscores; add `_relay` for a second container that reads the traffic, as `mysql` and `redis` do) with `cap_drop`, `no-new-privileges` and resource limits. Modules that hand out a shell go on the `melissae_shells` network, which has no outbound access.
3. Register it in `MODULE_REGISTRY` in `sensor/melissae-sensor.sh` (`name|service|port|description`). A module made of two containers also goes in `_mod_services()` there, and in `MODULE_CONTAINERS` in `sensor/daemon/sensor_daemon.py`.
4. Add a parser in `sensor/daemon/log_parser.py` and list it in `MODULE_PARSERS`. Build each event with `create_entry()`: set `kind="command"` on executed commands and `cve=` on CVE decoys. Check that the events show up in the dashboard search.
5. Add a sample log in `tests/samples/` and the events it must give in `tests/expected_events.yml`.
6. Add a visit to `VISITS` in `tests/decoys/check_decoys.py`, and the module to the `decoys` job in `.github/workflows/ci.yml`.

Keep the logs out of the attacker's reach: the session user must not be able to write or delete the authentication log, and `/dev/log` must stay closed to it (see `modules/telnet/startup.sh`). The parser accepts a shell command only from an IP that logged in to the same module less than 24 hours before, so forged lines in `commands.log` cannot blame an arbitrary address. Also disable reverse DNS in the daemon (`UseDNS no`, `hosts: files`): the login lines must carry the client IP, not a hostname the attacker controls.

The Telnet decoys close the connection after one failed login (`LOGIN_RETRIES 1`). Keep it that way: when `login:` comes back on the same connection, hydra sends an empty username and the previous username without its first letter as the password, so the real passwords of its list are never tried.

Keep the decoy impossible to recognise. The source code is public, so anything invented that is the same on every sensor becomes a signature:

- **Draw what you invent** (names, texts, sizes, settings, versions) from `DECOY_SEED` when the container starts, or with the tools of `modules/shared/build/` when the image is built. `compile.sh` builds a program that differs on each sensor, `texts.sh` hides the texts it contains, and `finish.sh` and `settle.sh` leave the files as the package of the distribution does.
- **Tell the same story as the other decoys**: take the hostname, the company, the application and the accounts from the persona (`sensor/persona.py`, `modules/shared/company.py`).
- **Let the real software answer** when you can, rather than imitating it.
- **Write no word that names the project or its purpose** where a visitor can read it: paths, processes, environment, errors, mounts. Add what your module shows to `tests/test_population.py`.

The recording of commands is a patch for the `bash` of Ubuntu (`modules/shell/bash.patch` and `record.c`), and the recording of logins patches for `sshd`, `telnetd` and `vsftpd` (`modules/logins/`). When Ubuntu or Debian publishes a new version of one of them, the build stops if the patch no longer applies. The answers of the Next.js decoy come from recordings: `modules/cve/CVE-2025-55182/pages/record.sh` adds a version.

### A detection rule

Add `rules/MLSxxx.yml` using the next free id. Follow the existing rules:

```yaml
id: MLS024
name: Short human-readable name
description: >
  What the rule detects and why it matters.
category: [ssh]
severity: low | medium | high | critical
enabled: true
schedule: "*/1 * * * *"
lookback: 1m
mql: 'protocol:ssh AND action:"Login failed"'
group_by: ip
threshold: 10
score: 40
tags: [bruteforce, ssh]
mitre: [T1110]
```

`category` lists the decoys that the rule watches, named and ordered as in `MODULE_REGISTRY`. The dashboard shows it and filters on it; the query alone decides what the rule matches. A rule on `protocol:http` also sees the web requests of the CVE and MCP decoys, and a rule on `protocol:telnet` sees `cve-2026-24061`.

Then add the rule to `tests/rule_events.yml`, with at least one event that triggers it (`match`) for each decoy of its category and one close event that does not (`ignore`). Check that the MQL query returns the expected events in the dashboard search before submitting. Besides the event fields (`ip`, `protocol`, `action`, `user`, `path`, `cve`…), MQL accepts `status` (HTTP status code) and `kind` (`command` for shell commands), e.g. `protocol:telnet AND kind:command`.

`field:value` looks for the value anywhere in the field: `action:id` also matches `cd hidden`. Use `field:=value` (or `field:="two words"`) when the field must be exactly the value, and quotes when a space matters, as in `action:"get "`.

The score follows the severity, and the tests check it:

| Severity | Score | What it means |
|----------|-------|---------------|
| `low` | 1–10 | Seen in ordinary scans. The first alert leaves the address benign |
| `medium` | 15–35 | Targeted search, or attempt that cannot succeed here |
| `high` | 35–60 | Real attack, or misuse of an open service. The first alert makes the address suspicious, not malicious |
| `critical` | 70–100 | The attacker got in or did damage: malicious at once |

The score of an address adds up the rules it triggers, plus 5 points each time the number of alerts of a rule doubles, at most 15 for `low` and `medium` rules: a scan that obtained nothing must not look like a break-in because of its volume. Give the same score to the same act on two services, and do not count the same requests twice in two rules.

### An Inspektor skill

Add a Markdown file in `manager/inspektor/skills/` following the existing ones: **Use when**, **Procedure**, **Tools used by this skill** and **Output format**.

---

## Issues

Use the issue templates. Titles start with a prefix:

| Prefix | Use for |
|--------|---------|
| `[BUG]` | Something broken — include steps, logs and versions |
| `[FEAT]` | A new feature or improvement |
| `[DOC]` | Missing or wrong documentation |

For large changes, open an issue first to align on the approach.

## Pull Request Process

1. Fork the repository and branch off `v2.18`, named after the type and issue: `feat/54-pdf-report`, `fix/61-sensor-enroll`, `doc/57-contributing`.
2. Keep commits small and focused, with a short imperative message that references the issue, e.g. `Improve PDF report formatting (#54)`.
3. Run `./tests/run.sh`, then test end-to-end: install, enroll a sensor, enable the module, check the dashboard.
4. Open a PR against `v2.18` that includes:
   - what changed and the linked issue (`Closes #<number>`)
   - for modules: the protocol/port used and a sample log entry
   - for UI changes: a screenshot
5. Address review comments; a maintainer merges once it is approved.

## Code of Conduct

By participating you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md). Report security vulnerabilities as described in [SECURITY.md](SECURITY.md), not in public issues.
