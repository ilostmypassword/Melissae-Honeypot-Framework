#!/usr/bin/env python3

from __future__ import annotations

import copy
import logging
import os
import re
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

import yaml
import boto3
from flask import Flask, jsonify, request
from langchain.agents import AgentExecutor, create_tool_calling_agent
from langchain_aws import ChatBedrock
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.prompts import ChatPromptTemplate, MessagesPlaceholder
from pymongo import MongoClient
from pymongo.errors import PyMongoError

import tools

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)s %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("inspektor")

BASE_DIR = Path(__file__).resolve().parent
REPORT_COLLECTION = "inspektor_report"

KICKOFF = "Produce the current threat briefing for the Melissae honeypot network."

IDLE_BRIEFING = (
    "## Threat Briefing\n\n"
    "**Posture:** Calm — no threats are currently tracked across the honeypot "
    "network.\n\n"
    "### Key Findings\n* No attacker activity has been recorded yet.\n\n"
    "### Recommended Actions\n1. Keep the honeypots exposed and monitor for the "
    "first probes."
)

DEFAULT_CONFIG: Dict = {
    "mongo": {"uri": "mongodb://melissae_mongo:27017", "db": "melissae"},
    "bedrock": {
        "region": "us-east-1",
        "model_id": "anthropic.claude-3-5-sonnet-20240620-v1:0",
        "temperature": 0.2,
        "max_tokens": 2048,
    },
    "inspektor": {"killchain_limit": 200},
}


def _deep_merge(base: Dict, override: Dict) -> Dict:
    out = dict(base)
    for key, val in (override or {}).items():
        if isinstance(val, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], val)
        else:
            out[key] = val
    return out


def load_config(path: str) -> Dict:
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    p = Path(path)
    if p.is_file():
        try:
            with open(p, "r", encoding="utf-8") as f:
                cfg = _deep_merge(cfg, yaml.safe_load(f) or {})
        except (OSError, yaml.YAMLError) as e:
            log.warning("Cannot read config %s (%s), using defaults", path, e)
    else:
        log.info("No config file at %s, using defaults", path)

    cfg["mongo"]["uri"] = os.getenv("MONGO_URI", cfg["mongo"]["uri"])
    cfg["mongo"]["db"] = os.getenv("MONGO_DB", cfg["mongo"]["db"])
    cfg["bedrock"]["region"] = os.getenv(
        "AWS_REGION", os.getenv("AWS_DEFAULT_REGION", cfg["bedrock"]["region"])
    )
    cfg["bedrock"]["model_id"] = os.getenv("BEDROCK_MODEL_ID", cfg["bedrock"]["model_id"])
    return cfg


def build_system_prompt() -> str:
    system = (BASE_DIR / "prompts" / "system.md").read_text(encoding="utf-8")
    index = tools.skills_index()
    if "{{skills}}" in system:
        return system.replace("{{skills}}", index)
    return f"{system.rstrip()}\n\n{index}"


def build_agent(cfg: Dict) -> AgentExecutor:
    client = boto3.client("bedrock-runtime", region_name=cfg["bedrock"]["region"])
    llm = ChatBedrock(
        client=client,
        model_id=cfg["bedrock"]["model_id"],
        model_kwargs={
            "temperature": cfg["bedrock"].get("temperature", 0.2),
            "max_tokens": cfg["bedrock"].get("max_tokens", 2048),
        },
    )
    prompt = ChatPromptTemplate.from_messages([
        ("system", build_system_prompt()),
        MessagesPlaceholder(variable_name="chat_history", optional=True),
        ("human", "{input}"),
        MessagesPlaceholder(variable_name="agent_scratchpad"),
    ])
    agent = create_tool_calling_agent(llm, tools.TOOLS, prompt)
    return AgentExecutor(
        agent=agent,
        tools=tools.TOOLS,
        max_iterations=15,
        verbose=False,
        return_intermediate_steps=True,
    )


def _format_utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _verdict_counts(threats: List[Dict]) -> Dict[str, int]:
    counts = {"malicious": 0, "suspicious": 0, "benign": 0}
    for t in threats:
        v = t.get("verdict", "benign")
        counts[v] = counts.get(v, 0) + 1
    return counts


def store_report(db, markdown: str, threats: List[Dict]) -> Dict:
    doc = {
        "_id": "latest",
        "markdown": markdown.strip(),
        "generated_at": _format_utc_iso(datetime.now(timezone.utc)),
        "threats_analyzed": len(threats),
        "counts": _verdict_counts(threats),
        "model": os.getenv("BEDROCK_MODEL_ID", DEFAULT_CONFIG["bedrock"]["model_id"]),
    }
    try:
        db[REPORT_COLLECTION].replace_one({"_id": "latest"}, doc, upsert=True)
    except PyMongoError as e:
        log.error("Could not store Inspektor report: %s", e)
    return {k: v for k, v in doc.items() if k != "_id"}


_FENCED_RE = re.compile(r"^```[\w-]*\n(?P<body>.*)\n```$", re.S)
_HEADING_RE = re.compile(r"^##\s", re.M)


def clean_briefing(markdown: str) -> str:
    text = markdown.strip()
    fenced = _FENCED_RE.match(text)
    if fenced:
        text = fenced.group("body").strip()
    heading = _HEADING_RE.search(text)
    if heading:
        text = text[heading.start():]
    return text


def _extract_text(result) -> str:
    body = result.get("output", "") if isinstance(result, dict) else str(result)
    if isinstance(body, list):
        body = "".join(b.get("text", "") if isinstance(b, dict) else str(b) for b in body)
    return body


_MAX_OBS_CHARS = 4000


def _stringify(value) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    try:
        import json as _json
        return _json.dumps(value, default=str, ensure_ascii=False)
    except Exception:
        return str(value)


def _strip_fence(text: str) -> str:
    return (text.replace(tools._UNTRUSTED_OPEN + "\n", "")
                .replace("\n" + tools._UNTRUSTED_CLOSE, ""))


def _truncate(text: str, limit: int = _MAX_OBS_CHARS) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n\n… [truncated, {len(text) - limit} more chars]"


# Convert (AgentAction, observation) tuples returned by LangChain into a
# JSON-friendly list the dashboard can render as a "thinking" trace.
def _trace_from_steps(result) -> List[Dict]:
    if not isinstance(result, dict):
        return []
    steps = result.get("intermediate_steps") or []
    trace: List[Dict] = []
    for idx, item in enumerate(steps):
        if not isinstance(item, tuple) or len(item) != 2:
            continue
        action, observation = item
        thought = getattr(action, "log", "") or ""
        # The LangChain `log` field often echoes the tool call; strip it
        # so we only show the model's reasoning prose, when there is any.
        thought = thought.strip()
        trace.append({
            "step": idx + 1,
            "tool": getattr(action, "tool", "") or "",
            "input": _truncate(_stringify(getattr(action, "tool_input", ""))),
            "output": _truncate(_strip_fence(_stringify(observation))),
            "thought": _truncate(thought, 1500),
        })
    return trace


app = Flask("inspektor")

_LOCK = threading.Lock()   # serialize LLM calls (one Bedrock conversation at a time)
_STATE: Dict = {"cfg": None, "agent": None, "db": None, "ready": False, "configured": False}


def _history_to_messages(history) -> List:
    """Convert a [{role, content}] chat history into LangChain messages."""
    messages = []
    for turn in history or []:
        if not isinstance(turn, dict):
            continue
        role = (turn.get("role") or "").lower()
        content = (turn.get("content") or "").strip()
        if not content:
            continue
        if role in ("user", "human"):
            messages.append(HumanMessage(content=content))
        elif role in ("assistant", "ai", "inspektor"):
            messages.append(AIMessage(content=content))
    return messages


def generate_report() -> Dict:
    """Run a full threat briefing, store it and return the report document."""
    db = _STATE["db"]
    try:
        threats = list(db["threats"].find({}, {"_id": 0, "verdict": 1}))
    except PyMongoError as e:
        raise RuntimeError(f"Cannot read threats: {e}") from e

    if not threats:
        log.info("No threats to analyze; publishing idle briefing")
        return store_report(db, IDLE_BRIEFING, threats)

    with _LOCK:
        markdown = clean_briefing(_extract_text(_STATE["agent"].invoke({"input": KICKOFF})))
    if not markdown:
        raise RuntimeError("Model returned an empty briefing")

    report = store_report(db, markdown, threats)
    log.info("Briefing published (%d threats analyzed)", len(threats))
    return report


@app.get("/health")
def health():
    return jsonify({
        "status": "ok" if _STATE["ready"] else "starting",
        "configured": bool(_STATE.get("configured")),
    })


@app.get("/skills")
def http_skills():
    return jsonify({"skills": tools.list_skills()})


@app.post("/report")
def http_report():
    if not _STATE["ready"]:
        return jsonify({"error": "Inspektor is still starting"}), 503
    try:
        return jsonify(generate_report())
    except Exception as e:  # noqa: BLE001 - surface a clean error to the dashboard
        log.error("Report generation failed: %s", e)
        return jsonify({"error": "Report generation failed"}), 502


@app.post("/chat")
def http_chat():
    if not _STATE["ready"]:
        return jsonify({"error": "Inspektor is still starting"}), 503

    payload = request.get_json(silent=True) or {}
    message = (payload.get("message") or "").strip()
    if not message:
        return jsonify({"error": "message is required"}), 400

    history = _history_to_messages(payload.get("history"))
    try:
        with _LOCK:
            result = _STATE["agent"].invoke({"input": message, "chat_history": history})
        reply = _extract_text(result).strip()
        trace = _trace_from_steps(result)
        return jsonify({"reply": reply or "(no answer)", "trace": trace})
    except Exception as e:  # noqa: BLE001
        log.error("Chat turn failed: %s", e)
        return jsonify({"error": "Inspektor could not process this request"}), 502


def init() -> None:
    cfg = load_config(os.getenv("INSPEKTOR_CONFIG", str(BASE_DIR / "config.yml")))
    tools.KILLCHAIN_LIMIT = int(cfg["inspektor"].get("killchain_limit", 200))

    _STATE["configured"] = bool(os.getenv("AWS_BEARER_TOKEN_BEDROCK", "").strip())
    if not _STATE["configured"]:
        log.warning(
            "AWS_BEARER_TOKEN_BEDROCK is not set — "
            "Bedrock calls will fail until an API key is provided."
        )

    log.info(
        "Inspektor init | model=%s region=%s",
        cfg["bedrock"]["model_id"], cfg["bedrock"]["region"],
    )

    while True:
        try:
            client = MongoClient(cfg["mongo"]["uri"], serverSelectionTimeoutMS=5000)
            client.admin.command("ping")
            tools.DB = client[cfg["mongo"]["db"]]
            break
        except PyMongoError as e:
            log.warning("MongoDB not ready (%s), retrying in 5s", e)
            time.sleep(5)

    _STATE["cfg"] = cfg
    _STATE["db"] = tools.DB
    _STATE["agent"] = build_agent(cfg)
    _STATE["ready"] = True
    log.info("Inspektor ready — listening for on-demand requests")


def main() -> None:
    init()
    port = int(os.getenv("INSPEKTOR_PORT", "8088"))
    app.run(host="0.0.0.0", port=port, threaded=True)


if __name__ == "__main__":
    main()
