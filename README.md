<h1 align="center"><img width="260" src="docs/logo.svg" alt="Melissae Honeypot Framework" /></h1>

<p align="center">
  <em>A distributed honeypot framework that lures attackers, scores them, and tells you the story of the attack.</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-2.18-brightgreen?style=flat-square" alt="Version" />
  <img src="https://img.shields.io/badge/Docker-Compose-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker" />
  <img src="https://img.shields.io/badge/Python-3-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python" />
  <img src="https://img.shields.io/badge/React-19-61DAFB?style=flat-square&logo=react&logoColor=white" alt="React" />
  <img src="https://img.shields.io/badge/MongoDB-4.4-47A248?style=flat-square&logo=mongodb&logoColor=white" alt="MongoDB" />
  <img src="https://img.shields.io/badge/mTLS-ECDSA%20P--384-FF6F00?style=flat-square&logo=letsencrypt&logoColor=white" alt="mTLS" />
  <img src="https://img.shields.io/badge/AWS%20Bedrock-AI-FF9900?style=flat-square&logo=amazonaws&logoColor=white" alt="AWS Bedrock" />
</p>

<p align="center">
  <a href="https://melissae-documentation.readthedocs.io"><strong>📖 Documentation</strong></a> &nbsp;·&nbsp;
  <a href="https://discord.gg/RXWn85cnYm"><strong>💬 Discord</strong></a> &nbsp;·&nbsp;
  <a href="#quick-start"><strong>🚀 Quick Start</strong></a>
</p>


https://github.com/user-attachments/assets/7948725e-ce12-4fda-adab-e900fe2b697e


---

## Why Melissae

Most honeypots give you a wall of logs. **Melissae gives you a fleet of decoys, a verdict on every attacker, and an AI analyst that explains what just happened.**

**Deceive**
- **12 decoys** : Web, SSH, FTP, Telnet, MySQL, Redis, Modbus/ICS, MQTT, an MCP server for AI agents and three CVE decoys. Each sensor draws its own accounts, hostname, web page, company and databases, and compiles its own recording programs, so no two look alike.
- **Sensor fleet** : Deploy sensors anywhere and run them from one manager, over mTLS with one-time enrollment tokens.
- **Password capture** : Records the username and password of every SSH, Telnet, FTP, MySQL, Redis and web login attempt.
- **File capture** : Identifies each file dropped over SSH, SFTP, Telnet, FTP or MySQL by its SHA-256, size and type, and names the IP behind it when that is certain.
- **Leaked secrets** : The web decoy leaves one believable secrets file behind (`.env`, `.git`, a Docker Compose file, an MCP or SFTP configuration, a script). The accounts inside work on SSH, Telnet, MySQL and Redis, which gives the reader away.

**Detect**
- **Scoring** : 52 YAML rules, each tied to its decoys, rate each IP from 0 to 100 (benign · suspicious · malicious).
- **Campaigns** : Links IPs that share a payload, a dropped file, a script, a toolkit or a credential list, and explains why.
- **Notifications** : Sends grouped alerts and sensor outages to Discord, Slack or any JSON endpoint.
- **Trusted IPs** : Your own scanners raise no alert and get no score.

**Investigate**
- **Dashboard** : Session replay, IOCs, alert triage, search, GeoIP map and network operator (AS) of each attacker.
- **Inspektor AI** : Optional analyst on Amazon Bedrock. Chat with your hive and export PDF briefings.
- **Integrations** : STIX 2.1 export and a read-only API with one revocable token per tool.

<details open>
<summary><strong>📊 Overview</strong></summary>
<br>
<img alt="Overview: KPIs, new alerts, live topology and daily activity" src="docs/screenshots/overview.png" />
</details>

<details>
<summary><strong>🚨 Alerts &amp; detection rules</strong></summary>
<br>
<img alt="Alert queue: one row per attacker, with its verdict and its rules, the most severe first" src="docs/screenshots/alerts.png" />
<img alt="Detection rules with severity, score and trigger" src="docs/screenshots/rules.png" />
</details>

<details>
<summary><strong>🕵️ Attacker profile &amp; session replay</strong></summary>
<br>
<img alt="Attacker profile: verdict breakdown, network operator, bait account, timeline and alerts" src="docs/screenshots/attacker-profile.png" />
<img alt="SSH and MySQL session replay with tagged commands" src="docs/screenshots/session-replay.png" />
</details>

<details>
<summary><strong>🌍 Attackers, map &amp; insights</strong></summary>
<br>
<img alt="Attackers list with verdicts, scores and STIX export" src="docs/screenshots/attackers.png" />
<img alt="GeoIP map of attack origins" src="docs/screenshots/attack-map.png" />
<img alt="Insights: most active addresses, countries, usernames and passwords tried" src="docs/screenshots/insights.png" />
</details>

<details>
<summary><strong>🕸️ Campaigns &amp; search</strong></summary>
<br>
<img alt="Campaign page: why the IPs are linked, dropped files they share, composition and activity" src="docs/screenshots/campaign.png" />
<img alt="Search with logical operators, passwords included" src="docs/screenshots/search.png" />
</details>

<details>
<summary><strong>🛰️ Sensors</strong></summary>
<br>
<img alt="Sensor fleet health, modules and egress firewall status" src="docs/screenshots/sensors.png" />
</details>

<details>
<summary><strong>🐝 Inspektor AI &amp; skills</strong></summary>
<br>
<img alt="Inspektor AI briefing and chat" src="docs/screenshots/inspektor.png" />
<img alt="Skills page: the procedures Inspektor follows and the tools it uses" src="docs/screenshots/skills.png" />
</details>

---

## Modules

| Module | Port | What attackers get | Detection highlights |
|---|---|---|---|
| `http` | 80 | Nginx site, with a sign-in page or a forgotten secrets file depending on the sensor | Scanners, path probing, credentials, request bodies, reuse of the bait account it gives away |
| `ssh` | 22 | OpenSSH, isolated shell | Brute force, logins, commands, dropped files, post-compromise |
| `ftp` | 21 + passive range | vsftpd | Brute force, anonymous access, uploads, dropped files |
| `telnet` | 23 | Telnet login, isolated shell | Brute force, logins, commands, dropped files, post-compromise |
| `mysql` | 3306 | Real MySQL server behind a relay, weak account, invented company data | Brute force, logins, queries, files and functions written, destruction and ransom |
| `redis` | 6379 | Real Redis server behind a relay, open without a password | Commands, cron and SSH key writes, rogue replicas, destruction |
| `modbus` | 502 | Modbus/TCP PLC | Register and coil writes |
| `mqtt` | 1883 | MQTT broker | Subscriptions, publishes |
| `mcp` | 8000 | Fake MCP server with tools for AI agents: tables, files, servers. Nothing is run | Discovery, tool calls, reuse of the bait account it gives away |
| `cve-2026-24061` | 23 | Telnet `-f root` authentication bypass, root shell | Exploitation, root commands |
| `cve-2021-41773` | 8080 | Apache 2.4.49 path traversal and CGI command execution | Traversal attempts, file disclosure, command execution |
| `cve-2025-55182` | 80 | React2Shell: Next.js decoy, commands run in an isolated container | Exploitation attempts, command execution |

`telnet` and `cve-2026-24061` both listen on port 23, `http` and `cve-2025-55182` on port 80: enable one or the other. Modules that hand out a shell (`ssh`, `telnet`), the databases (`mysql`, `redis`), the CVE decoys and `mcp` run on an isolated network without outbound access.

The `http` and `mcp` decoys give away a bait account, drawn once per sensor, that `ssh`, `telnet`, `mysql` and `redis` accept: enable one of them with it. The secrets file can also hold a database account, that only `mysql` accepts. A login with one of these accounts raises a critical alert and links the IP that read it to the one that uses it.

---

## Quick Start

### 1. Manager

```bash
git clone https://github.com/ilostmypassword/Melissae.git
cd Melissae/manager/ && chmod +x melissae-manager.sh
./melissae-manager.sh
```
```text
manager [0 active] > install
manager [0 active] > start
manager [3 active] > enroll my-sensor <sensor-ip>
```

> After `install`, add your user to the `docker` group: `sudo usermod -aG docker <username> && newgrp docker`

### 2. Sensor

> [!IMPORTANT]
> Deploy sensors on dedicated servers, properly isolated from your production infrastructure.

```bash
git clone https://github.com/ilostmypassword/Melissae.git
cd Melissae/sensor/ && chmod +x melissae-sensor.sh
./melissae-sensor.sh
```
```text
sensor:? [0 active] > install https://<manager-ip>:8443 <token> <pin>
sensor:my-sensor [0 active] > enable <module>...
sensor:my-sensor [0 active] > start
```

> No module is enabled on a new sensor: see them with `list`, then enable the ones you want, for example `enable ssh ftp telnet`.

> The SSH, Telnet, FTP, MySQL, Redis and web decoys record the passwords tried by attackers, and the web decoy records request bodies. To stop recording both, add `RECORD_PASSWORDS=no` to `sensor/.env` and run `start` again. Usernames are still recorded. Passwords never appear in the read-only API, STIX exports or Inspektor.

### 3. Open the dashboard

```
https://<manager-ip>
```

### 4. Optional extras

| Manager command | What it does |
|---|---|
| `webhook set` | Send alerts to Discord, Slack or a JSON endpoint |
| `trusted add <ip\|range>` | Never raise alerts for your own scanners |
| `tokens create <name>` | Give a tool read-only access to `/api/v1/` |
| `inspektor` | Enable the AI analyst with a Bedrock API key |

> The webhook URL is kept in `manager/.env`, where you can also set `WEBHOOK_REPEAT_MINUTES` (pause before the same rule and IP is notified again, 60 by default) and `DASHBOARD_URL` (address used in the links).

📚 Need more? See the [**full installation guide**](https://melissae-documentation.readthedocs.io/en/latest/getting-started.html).

---

## Documentation

[Overview](https://melissae-documentation.readthedocs.io/en/latest/overview.html) · [Architecture](https://melissae-documentation.readthedocs.io/en/latest/architecture.html) · [Modules](https://melissae-documentation.readthedocs.io/en/latest/modules.html) · [Dashboard](https://melissae-documentation.readthedocs.io/en/latest/dashboard.html) · [Scoring](https://melissae-documentation.readthedocs.io/en/latest/scoring.html) · [Inspektor](https://melissae-documentation.readthedocs.io/en/latest/inspektor.html) · [Getting Started](https://melissae-documentation.readthedocs.io/en/latest/getting-started.html) · [CLI Reference](https://melissae-documentation.readthedocs.io/en/latest/cli-reference.html) · [Contributing](https://melissae-documentation.readthedocs.io/en/latest/contributing.html)

## Contributing

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md) and join the hive on [Discord](https://discord.gg/RXWn85cnYm).

## Credits

[summoningshells](https://github.com/summoningshells) · [Mlh4040](https://github.com/Mlh4040)
