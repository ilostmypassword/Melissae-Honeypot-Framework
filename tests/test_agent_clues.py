import pytest

import agent_clues

CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36"


def event(second=0, **fields):
    return {"timestamp": f"2026-06-01T10:00:{second:02d}.000000Z", "protocol": "http", "action": "GET", **fields}


def labels(*events):
    return [clue["label"] for clue in agent_clues.agent_clues(list(events))]


@pytest.mark.parametrize("user_agent", [
    CHROME, "", "curl/8.5.0", "python-httpx/0.28.1", "zgrab/0.x", None, 7,
    "Mozilla/5.0 (Macintosh) AppleWebKit/537.36 Cursor/1.7.2 Chrome/138.0 Electron/37.2 Safari/537.36",
    "my-claude-code-fork/1.0", "Mozilla/5.0 (compatible; strix/1.0)",
])
def test_ordinary_user_agents_are_not_clues(user_agent):
    assert labels(event(**{"user-agent": user_agent})) == []


@pytest.mark.parametrize("fields, name", [
    ({"user-agent": "claude-cli/2.1.0 (external, cli)"}, "Claude Code"),
    ({"user-agent": "Mozilla/5.0 (compatible; ChatGPT-User/1.0; +https://openai.com/bot)"}, "ChatGPT"),
    ({"protocol": "mcp", "action": "initialize", "client": "cursor-vscode 1.0.0"}, "Cursor"),
    ({"protocol": "mcp", "action": "initialize", "client": "Claude-Code"}, "Claude Code"),
])
def test_declared_tools(fields, name):
    clue, = agent_clues.agent_clues([event(**fields)])
    assert clue["label"] == "AI tool declared" and clue["evidence"].startswith(f"{name} (")


def test_mcp_handshake_alone_is_not_a_clue():
    steps = [event(n, protocol="mcp", action=a, client="census 1.0") for n, a in
             enumerate(("initialize", "tools/list"))]
    assert labels(*steps) == []
    clue, = agent_clues.agent_clues([*steps, event(3, protocol="mcp", action="list_servers", kind="command")])
    assert clue["evidence"] == "handshake, then tool list, then 1 tool call (client: census 1.0)"


def test_llm_api_and_configuration_search():
    assert labels(event(protocol="ssh", action="curl https://api.openai.com/v1/models", kind="command")) == [
        "LLM API contacted from a shell"]
    assert labels(event(protocol="ssh", action="curl https://api.openai.com.example.net", kind="command")) == []
    assert labels(event(path="/.cursor/mcp.json")) == ["AI tool configuration searched"]
    assert labels(event(path="/mcp"), event(path="/cursor.js")) == []


def test_a_fast_bot_is_not_an_agent():
    commands = [event(n, protocol="ssh", action=f"echo {n}", kind="command") for n in range(12)]
    assert labels(*commands) == []
    clues = agent_clues.agent_clues([*commands, event(20, path="/mcp.json")])
    assert clues[-1]["evidence"] == "median of 1.0 s between 12 commands: a script or an agent"


def test_evidence_is_bounded_and_on_one_line():
    clue, = agent_clues.agent_clues([event(**{"user-agent": "claude-cli/1\n" + "A" * 5000})])
    assert len(clue["evidence"]) <= agent_clues.EVIDENCE_MAX and "\n" not in clue["evidence"]
