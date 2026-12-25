import re
import statistics
from datetime import datetime
from typing import Dict, List, Optional

USER_AGENT_TOOLS = (
    ("claude-code", "Claude Code"),
    ("claude-cli", "Claude Code"),
    ("claude-user", "Claude"),
    ("codex_cli_rs", "OpenAI Codex"),
    ("chatgpt-user", "ChatGPT"),
    ("perplexity-user", "Perplexity"),
    ("google-gemini-cli", "Gemini CLI"),
    ("hexstrike-http-framework", "HexStrike AI"),
    ("hexstrike-browseragent", "HexStrike AI"),
)

MCP_CLIENTS = {
    "claude-code": "Claude Code",
    "claude-ai": "Claude",
    "codex-mcp-client": "OpenAI Codex",
    "gemini-cli-mcp-client": "Gemini CLI",
    "cursor-vscode": "Cursor",
    "opencode": "OpenCode",
    "goose": "Goose",
}

LLM_API_HOSTS = (
    "api.deepseek.com", "open.bigmodel.cn", "api.x.ai", "xcai.pro", "api.anthropic.com",
    "api.openai.com", "generativelanguage.googleapis.com", "openrouter.ai",
)

AI_CONFIG_PATHS = (
    "mcp.json", "mcp_config.json", "/.cursor/", "/.claude/", "/.claude.json", "/.codex/", "/.gemini/",
    "/.windsurf/", "claude_desktop_config.json",
)

MIN_COMMANDS = 8
FAST_GAP = 1.5
SESSION_GAP = 1800
EVIDENCE_MAX = 200


def _word(token: str) -> re.Pattern:
    return re.compile(r"(?<![A-Za-z0-9_-])" + re.escape(token) + r"(?![A-Za-z0-9_-])", re.IGNORECASE)


_USER_AGENT_RES = tuple((_word(token), name) for token, name in USER_AGENT_TOOLS)
_LLM_RES = tuple((re.compile(r"(?<![A-Za-z0-9-])" + re.escape(host) + r"(?![A-Za-z0-9.-]*[A-Za-z0-9])",
                             re.IGNORECASE), host) for host in LLM_API_HOSTS)


def _text(event: Dict, field: str) -> str:
    value = event.get(field)
    return value if isinstance(value, str) else ""


def _clip(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= EVIDENCE_MAX else text[:EVIDENCE_MAX - 1] + "…"


def _count(number: int, word: str) -> str:
    return f"{number} {word}{'' if number == 1 else 's'}"


def _seconds(timestamp: str) -> Optional[float]:
    try:
        return datetime.fromisoformat(timestamp.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _clue(label: str, evidence: str, event: Dict) -> Dict:
    return {"label": label, "evidence": _clip(evidence), "first_seen": event.get("timestamp")}


def _declared_tools(events: List[Dict]) -> List[Dict]:
    found = {}
    for event in events:
        user_agent, client = _text(event, "user-agent"), _text(event, "client")
        name = MCP_CLIENTS.get(client.rsplit(" ", 1)[0].lower()) if client else None
        if name:
            found.setdefault(name, _clue("AI tool declared", f"{name} (MCP client: {client})", event))
        for pattern, name in _USER_AGENT_RES if user_agent else ():
            if pattern.search(user_agent):
                found.setdefault(name, _clue("AI tool declared", f"{name} (User-Agent: {user_agent})", event))
    return list(found.values())


def _mcp_use(events: List[Dict]) -> List[Dict]:
    exchanges = [event for event in events if event.get("protocol") == "mcp"]
    calls = [event for event in exchanges if event.get("kind") == "command"]
    if not calls:
        return []
    first_call = _text(calls[0], "timestamp")
    before = {_text(event, "action") for event in exchanges if _text(event, "timestamp") <= first_call}
    steps = [step for action, step in (("initialize", "handshake"), ("tools/list", "tool list")) if action in before]
    client = next((_text(event, "client") for event in exchanges if _text(event, "client")), "")
    evidence = ", then ".join([*steps, _count(len(calls), "tool call")])
    if client:
        evidence += f" (client: {client})"
    return [_clue("MCP tools used", evidence, calls[0])]


def _llm_api(events: List[Dict]) -> List[Dict]:
    found, first = [], None
    for event in events:
        if event.get("kind") != "command":
            continue
        for pattern, host in _LLM_RES:
            if host not in found and pattern.search(_text(event, "action")):
                found.append(host)
                first = first or event
    return [_clue("LLM API contacted from a shell", ", ".join(found), first)] if found else []


def _ai_config(events: List[Dict]) -> List[Dict]:
    found, first = [], None
    for event in events:
        path = _text(event, "path")
        if event.get("protocol") != "http" or event.get("kind") == "command" or path in found:
            continue
        if any(marker in path.lower() for marker in AI_CONFIG_PATHS):
            found.append(path)
            first = first or event
    return [_clue("AI tool configuration searched", ", ".join(found), first)] if found else []


def _rhythm(events: List[Dict]) -> List[Dict]:
    commands = [event for event in events if event.get("kind") == "command"]
    if len(commands) < MIN_COMMANDS:
        return []
    last, gaps = {}, []
    for event in commands:
        moment = _seconds(_text(event, "timestamp"))
        if moment is None:
            continue
        place = (event.get("protocol"), event.get("sensor_id"))
        if place in last and 0 <= moment - last[place] <= SESSION_GAP:
            gaps.append(moment - last[place])
        last[place] = moment
    if len(gaps) < MIN_COMMANDS - 1:
        return []
    median = statistics.median(gaps)
    pace = "a script or an agent" if median < FAST_GAP else "no conclusion on its own"
    shown = f"{median:.1f} s" if median >= 0.1 else "less than 0.1 s"
    return [_clue("Command rhythm", f"median of {shown} between {len(commands)} commands: {pace}", commands[0])]


def agent_clues(events: List[Dict]) -> List[Dict]:
    clues = [*_declared_tools(events), *_mcp_use(events), *_llm_api(events), *_ai_config(events)]
    return clues + _rhythm(events) if clues else []
