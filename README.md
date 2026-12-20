# Melissae Honeypot Framework

<p align="center">
  <img width="320" height="320" alt="Melissae Logo" src="https://github.com/user-attachments/assets/6aeb5230-8f2e-427d-aa38-4d23519ede2e" />
</p>

<p align="center">
  <em>A distributed honeypot framework that lures attackers, scores them, and tells you the story of the attack.</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-2.8-brightgreen?style=flat-square" alt="Version" />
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
- **Rule-based scoring** : 18 YAML detection rules rate each IP from 0 to 100 (benign · suspicious · malicious).
- **Campaign clustering** : Links IPs that share a payload host, a shell script, a toolkit fingerprint or a credential dictionary into campaigns, explains why they are linked, and raises the score of an IP whose campaign already counts a malicious member.
- **Inspektor AI** : Optional threat analyst on Amazon Bedrock + LangChain; chat with your hive, export PDF briefings, browse the skills it follows. Enabled at install or later with the `inspektor` manager command, using a Bedrock API key.
- **Investigation dashboard** : Attacker profiles with shell session replay and extracted IOCs, campaign pages, keyboard-driven alert triage, server-side search with logical operators, GeoIP map, fleet health, STIX 2.1 export and a `Ctrl/⌘+K` command palette.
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
| `ftp` | 21 | vsftpd | Brute force, anonymous access, uploads |
| `telnet` | 23 | Telnet login, isolated shell | Brute force, logins, commands, post-compromise |
| `modbus` | 502 | Modbus/TCP PLC | Register and coil writes |
| `mqtt` | 1883 | MQTT broker | Subscriptions, publishes |
| `cve-2026-24061` | 23 | Telnet `-f root` authentication bypass, root shell | Exploitation, root commands |
| `cve-2021-41773` | 8080 | Apache 2.4.49 path traversal and CGI command execution (CVE-2021-41773 / CVE-2021-42013, from [vulhub](https://github.com/vulhub/vulhub/tree/master/httpd/CVE-2021-41773)) | Traversal attempts (MLS016), file disclosure (MLS017), command execution (MLS018) |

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

> [!NOTE]
> Copy the `install` line printed by `enroll` on the manager: `<pin>` (`sha256//…`) is the fingerprint of the manager's public key, checked before the sensor trusts anything it receives. The SSH, Telnet and CVE honeypots run on an isolated network and cannot open outbound connections (`firewall status`).

### 3. Open the dashboard

```
https://<manager-ip>
```

📚 Need more? See the [**full installation guide**](https://melissae-documentation.readthedocs.io/en/latest/getting-started.html).

### Upgrading to 2.8

2.8 is a clean break. Plan a fresh install rather than an in-place update:

- **Agents are now sensors.** The `agent/` folder is now `sensor/`, `melissae-agent.sh` is now `melissae-sensor.sh`, and the API and database use `sensor_id`. Install every sensor again from `sensor/` and enroll it with a new token. Events stored by 2.7 are not linked to a sensor.
- **Rebuild the module images** (`stop`, `build`, then `start` on each sensor) to get the hardened SSH and Telnet modules, as well as the new `cve-2021-41773` module.
- **The dashboard API is rate limited** by nginx and answers `429` when the limit is exceeded. The dashboard retries on its own; scripts that poll the API should do the same.

### Log integrity

Shell modules write their logs out of the session user's reach: the authentication log and `/dev/log` cannot be written by the attacker, and the IP comes from the connection itself, never from reverse DNS. The sensor only accepts a shell command from an IP that logged in to the same module within the last 24 hours.

> [!WARNING]
> `cve-2026-24061` hands out a real root shell inside its container, so nothing inside the container is safe from the attacker. Its events show what the attacker did, but they are not tamper-proof: an attacker can still replay commands under an IP that has logged in.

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
