# Melissae Honeypot Framework

<p align="center">
  <img width="320" height="320" alt="Melissae Logo" src="https://github.com/user-attachments/assets/6aeb5230-8f2e-427d-aa38-4d23519ede2e" />
</p>

<p align="center">
  <em>A distributed honeypot framework that lures attackers, scores them, and tells you the story of the attack.</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-2.11-brightgreen?style=flat-square" alt="Version" />
  <img src="https://img.shields.io/badge/React-19-61DAFB?style=flat-square&logo=react&logoColor=white" alt="React" />
  <img src="https://img.shields.io/badge/Vite-6-646CFF?style=flat-square&logo=vite&logoColor=white" alt="Vite" />
  <img src="https://img.shields.io/badge/Tailwind-3.4-06B6D4?style=flat-square&logo=tailwindcss&logoColor=white" alt="Tailwind" />
  <img src="https://img.shields.io/badge/Flask-3-000000?style=flat-square&logo=flask&logoColor=white" alt="Flask" />
  <img src="https://img.shields.io/badge/MongoDB-4.4-47A248?style=flat-square&logo=mongodb&logoColor=white" alt="MongoDB" />
  <img src="https://img.shields.io/badge/Docker-Compose-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker" />
  <img src="https://img.shields.io/badge/Nginx-mTLS-009639?style=flat-square&logo=nginx&logoColor=white" alt="Nginx mTLS" />
  <img src="https://img.shields.io/badge/Python-3-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python" />
  <img src="https://img.shields.io/badge/mTLS-ECDSA%20P--384-FF6F00?style=flat-square&logo=letsencrypt&logoColor=white" alt="mTLS" />
  <img src="https://img.shields.io/badge/AWS%20Bedrock-AI-FF9900?style=flat-square&logo=amazonaws&logoColor=white" alt="AWS Bedrock" />
  <img src="https://img.shields.io/badge/LangChain-Agent-1C3C3C?style=flat-square&logo=langchain&logoColor=white" alt="LangChain" />
</p>

<p align="center">
  <a href="https://melissae-documentation.readthedocs.io"><strong>📖 Documentation</strong></a> &nbsp;·&nbsp;
  <a href="https://discord.gg/RXWn85cnYm"><strong>💬 Discord</strong></a> &nbsp;·&nbsp;
  <a href="#quick-start"><strong>🚀 Quick Start</strong></a>
</p>

---

## Why Melissae

Most honeypots give you a wall of logs. **Melissae gives you a fleet of decoys, a verdict on every attacker, and an AI analyst that explains what just happened.**

- **Manager / sensor fleet** : Deploy lightweight sensors anywhere, manage them from a single hive.
- **Zero-trust by default** : Every sensor talks to the manager over mTLS (ECDSA P-384), enrolled with one-time tokens.
- **Unique decoys** : Each sensor draws its own accounts, hostname, web page and FTP ports, so no two sensors share a fingerprint.
- **Rule-based scoring** : 23 YAML detection rules rate each IP from 0 to 100 (benign · suspicious · malicious).
- **Trusted IPs** : List your own scanners and monitoring tools with the `trusted` manager command. They raise no alert and get no score, and their logs stay searchable.
- **Notifications** : Sends alerts to Discord, Slack or any JSON endpoint, from the severity you choose, and tells you when a sensor goes down or comes back. Alerts are grouped by rule and IP, so a brute-force sends one message. Set it up with the `webhook set` manager command.
- **Password capture** : Records the username and password of every SSH, Telnet and FTP login attempt, shows the most used ones, and keeps passwords out of the external API, STIX exports and Inspektor. Can be turned off on each sensor.
- **Campaign clustering** : Links IPs that share a payload host, a shell script, a toolkit fingerprint, a credential dictionary or rare username/password pairs into campaigns, explains why they are linked, tracks how they grow and merge, flags known frameworks such as ARTEX, and raises the score of an IP whose campaign already counts a malicious member.
- **Read-only API** : Give each external tool its own token with the `tokens` manager command. It can read the threats, attackers and campaigns under `/api/v1/`, or only what changed since its last read. It cannot change anything and can be revoked at any time.
- **Inspektor AI** : Optional threat analyst on Amazon Bedrock + LangChain; chat with your hive, export PDF briefings, browse the skills it follows. Enabled at install or later with the `inspektor` manager command, using a Bedrock API key.
- **Investigation dashboard** : Attacker profiles with shell session replay and extracted IOCs, campaign pages, keyboard-driven alert triage, server-side search with logical operators, GeoIP map, network operator (AS) of each attacker, fleet health, STIX 2.1 export (stable IDs, indicators expire 30 days after the last activity) and a `Ctrl/⌘+K` command palette.
- **8 honeypot modules** : Web (Nginx/Apache), SSH, FTP, Telnet, Modbus/ICS, MQTT, plus CVE decoys: CVE-2026-24061 (Telnet auth bypass) and CVE-2021-41773 / CVE-2021-42013 (Apache path traversal to CGI command execution).

<br>

<details open>
<summary><strong>📊 Overview</strong></summary>
<br>
<p align="center">
  <img width="1920" height="935" alt="Overview: KPIs with campaigns, new alerts, live topology, daily activity" src="docs/screenshots/overview.png" />
</p>
</details>

<details>
<summary><strong>🚨 Alert triage &amp; detection rules</strong></summary>
<br>
<p align="center">
  <img width="1920" height="935" alt="Alert queue grouped by rule and source, new since last visit" src="docs/screenshots/alerts.png" />
</p>
<p align="center">
  <img width="1920" height="935" alt="Detection rules with severity, score and trigger" src="docs/screenshots/rules.png" />
</p>
</details>

<details>
<summary><strong>🕵️ Attacker profile &amp; session replay</strong></summary>
<br>
<p align="center">
  <img width="1920" height="935" alt="Attacker profile: verdict breakdown, activity timeline, alerts and analyst note" src="docs/screenshots/attacker-profile.png" />
</p>
<p align="center">
  <img width="1920" height="935" alt="Shell sessions grouped per protocol with visits, tagged commands and replay" src="docs/screenshots/session-replay.png" />
</p>
</details>

<details>
<summary><strong>🌍 Attackers, GeoIP map &amp; insights</strong></summary>
<br>
<p align="center">
  <img width="1920" height="935" alt="Attackers list with verdicts, scores and STIX export" src="docs/screenshots/attackers.png" />
</p>
<p align="center">
  <img width="1920" height="935" alt="GeoIP attack origins map" src="docs/screenshots/attack-map.png" />
</p>
<p align="center">
  <img width="1920" height="935" alt="Insights: logins, Modbus writes, most active attackers, countries" src="docs/screenshots/insights.png" />
</p>
</details>

<details>
<summary><strong>🕸️ Campaigns</strong></summary>
<br>
<p align="center">
  <img width="1920" height="935" alt="Campaign page: why the IPs are linked, composition, activity, shared commands and indicators" src="docs/screenshots/campaign.png" />
</p>
</details>

<details>
<summary><strong>🔎 Search</strong></summary>
<br>
<p align="center">
  <img width="1920" height="935" alt="Server-side search with logical operators" src="docs/screenshots/search.png" />
</p>
</details>

<details>
<summary><strong>🛰️ Sensors</strong></summary>
<br>
<p align="center">
  <img width="1920" height="935" alt="Sensor fleet health, modules and egress firewall status" src="docs/screenshots/sensors.png" />
</p>
</details>

<details>
<summary><strong>🐝 Inspektor AI &amp; skills</strong></summary>
<br>
<p align="center">
  <img width="1920" height="935" alt="Inspektor AI briefing and chat" src="docs/screenshots/inspektor.png" />
</p>
<p align="center">
  <img width="1920" height="935" alt="Skills page: the procedures Inspektor follows and the tools each one uses" src="docs/screenshots/skills.png" />
</p>
</details>

---

## Modules

| Module | Port | What attackers get | Detection highlights |
|---|---|---|---|
| `http` | 80 | Nginx reverse proxy in front of two Apache sites | Scanners, path probing |
| `ssh` | 22 | OpenSSH, isolated shell | Brute force, logins, commands, post-compromise |
| `ftp` | 21 + passive range | vsftpd | Brute force, anonymous access, uploads |
| `telnet` | 23 | Telnet login, isolated shell | Brute force, logins, commands, post-compromise |
| `modbus` | 502 | Modbus/TCP PLC | Register and coil writes |
| `mqtt` | 1883 | MQTT broker | Subscriptions, publishes |
| `cve-2026-24061` | 23 | Telnet `-f root` authentication bypass, root shell | Exploitation, root commands |
| `cve-2021-41773` | 8080 | Apache 2.4.49 path traversal and CGI command execution | Traversal attempts, file disclosure, command execution |

`telnet` and `cve-2026-24061` both listen on port 23: enable one or the other. Modules that hand out a shell (`ssh`, `telnet`, both CVE decoys) run on an isolated network without outbound access.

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
sensor:my-sensor [0 active] > enable <module>
sensor:my-sensor [0 active] > start
```

> The SSH, Telnet and FTP decoys record the passwords tried by attackers. To stop recording them, add `RECORD_PASSWORDS=no` to `sensor/.env` and run `start` again. Usernames are still recorded.

### 3. Open the dashboard

```
https://<manager-ip>
```

### 4. Get notified (optional)

```text
manager [3 active] > webhook set
```

> Each message shows the rule, severity, IP, sensor, time, number of events and last action, with a link to the attacker page. The webhook URL is kept in `manager/.env`, where you can also change two settings: `WEBHOOK_REPEAT_MINUTES` (pause before the same rule and IP is notified again, 60 by default) and `DASHBOARD_URL` (address used in the links, the manager address by default).

📚 Need more? See the [**full installation guide**](https://melissae-documentation.readthedocs.io/en/latest/getting-started.html).

---

## Documentation

| | Section | |
|:---:|---|---|
| 📋 | [Overview](https://melissae-documentation.readthedocs.io/en/latest/overview.html) | Features, capabilities, screenshots |
| 🏗️ | [Architecture](https://melissae-documentation.readthedocs.io/en/latest/architecture.html) | Manager/sensor model, mTLS, PKI, workflow |
| 📦 | [Modules](https://melissae-documentation.readthedocs.io/en/latest/modules.html) | Honeypot modules, log formats, configuration |
| 📊 | [Dashboard](https://melissae-documentation.readthedocs.io/en/latest/dashboard.html) | Pages, search engine, threat intelligence |
| 🎯 | [Scoring](https://melissae-documentation.readthedocs.io/en/latest/scoring.html) | Detection rules, signals, verdicts |
| 🐝 | [Inspektor](https://melissae-documentation.readthedocs.io/en/latest/inspektor.html) | AI threat analyst |
| 🚀 | [Getting Started](https://melissae-documentation.readthedocs.io/en/latest/getting-started.html) | Installation, enrollment, configuration |
| ⌨️ | [CLI Reference](https://melissae-documentation.readthedocs.io/en/latest/cli-reference.html) | Manager and sensor commands |
| 🤝 | [Contributing](https://melissae-documentation.readthedocs.io/en/latest/contributing.html) | Roadmap and how to contribute |

---

## Contributing

Contributions are welcome, see [CONTRIBUTING.md](CONTRIBUTING.md) and join the hive on Discord:

<p>
  <a href="https://discord.gg/RXWn85cnYm"><img src="https://img.shields.io/badge/Discord-Join%20the%20hive-5865F2?style=flat-square&logo=discord&logoColor=white" alt="Discord" /></a>
</p>

## Credits

- [summoningshells](https://github.com/summoningshells)
- [Mlh4040](https://github.com/Mlh4040)
