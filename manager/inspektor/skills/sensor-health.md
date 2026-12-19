# Skill: Sensor Health

**Use when:** the operator asks about the sensor fleet — sensors, coverage, where
activity comes from, which honeypots are up, "is everything reporting".

## Procedure

1. Call `get_sensors` to list registered sensors with their `status`, `last_seen`,
   `host`, and enabled `modules`.
2. Flag any sensor that is not `healthy` or whose `last_seen` is stale — those are
   the real reporting blind spots.
3. Call `get_log_overview` to see, per sensor (`by_sensor`), how much traffic each
   sensor has actually captured. **Judge "silent" from this, never from
   `threats`:** a sensor can be `healthy` and busy in `logs` while having zero
   scored threats. Only a sensor with no log events is genuinely silent.
4. If asked specifically what one sensor has seen, confirm with
   `search_logs` (`field: sensor_id`, `value: <name>`) before concluding.
5. Relate coverage to activity: enabled `modules` tell you what a sensor *can*
   catch; the per-sensor log counts tell you what it *did*. A healthy sensor with
   zero events may signal an exposure/reachability gap rather than calm.

## Tools used by this skill

{{tools: get_sensors, get_log_overview, search_logs, get_global_stats}}

## Output format

* **Fleet line:** N sensors, how many healthy vs degraded/offline.
* **Per-sensor table:** `Sensor | Host | Status | Last seen | Modules | Events seen`.
  Highlight unhealthy or stale rows, and any healthy sensor with zero events.
* **Coverage note:** 1 to 2 sentences on gaps. Distinguish "not reporting" (health
  problem) from "reporting but no scored threats" (normal lag) from "healthy but
  zero events" (possible exposure gap).
