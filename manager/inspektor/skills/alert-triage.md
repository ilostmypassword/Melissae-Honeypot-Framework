# Skill: Alert Triage

**Use when:** the operator asks what is firing right now, about recent alerts, or
about a specific detection rule (e.g. "any criticals lately?", "what fired in the
last hour", "explain MLS009 hits").

## Procedure

1. Call `get_recent_alerts` (raise `limit` for a broad window) for the latest
   firings: rule id/name, severity, score, IP, sensor, MITRE, time.
2. Group by **rule** and **severity**; surface the IPs behind the most severe or
   most repeated alerts.
3. For the noteworthy IPs only, drill in one batch: `get_threat` for cumulative
   score/verdict/other rules, and `get_killchain` if the operator wants the
   underlying actions.
4. Separate signal from noise: scans (MLS005/MLS006/MLS012/MLS026/MLS049) are
   background; web attack attempts (MLS023/MLS045/MLS046/MLS047/MLS048) are often
   sent blindly to every address; prioritize critical rules (successful logins, post-exploitation,
   CVE) and high-impact ones (ICS writes MLS007, MQTT tampering MLS014).
   Brute-force rules (MLS002/MLS008/MLS013) matter mainly when the same IP also
   fired a success rule: that sequence means the attacker got in.

## Tools used by this skill

{{tools: get_recent_alerts, get_threat, get_killchain}}

## Output format

* **Summary line:** how many alerts, over what window, how many critical.
* **By severity / rule:** a compact table (`Rule | Count | Top IP(s) | Severity`).
* **Worth attention:** 1 to 3 bullets on the alerts that matter and why.
