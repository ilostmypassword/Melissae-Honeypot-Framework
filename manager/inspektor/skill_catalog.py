from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Dict, List, Mapping

SKILL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_TOOL_REFS_RE = re.compile(r"\{\{tools:([^}]*)\}\}")


def _squash(text: str) -> str:
    return " ".join((text or "").split())


def skill_paths(skills_dir: Path) -> List[Path]:
    if not skills_dir.is_dir():
        return []
    return [p for p in sorted(skills_dir.glob("*.md")) if SKILL_NAME_RE.match(p.stem)]


def skill_meta(name: str, text: str) -> Dict[str, str]:
    title = name.replace("-", " ").title()
    summary: List[str] = []
    in_summary = False
    for line in text.splitlines():
        s = line.strip()
        if in_summary:
            if not s:
                break
            summary.append(s)
        elif s.startswith("# Skill:"):
            title = s[len("# Skill:"):].strip() or title
        elif s.lower().startswith("**use when:**"):
            summary.append(s.split("**", 2)[-1].strip())
            in_summary = True
    return {"name": name, "title": title, "summary": " ".join(summary).strip()}


def tool_refs(text: str) -> List[str]:
    names: List[str] = []
    for group in _TOOL_REFS_RE.findall(text):
        for name in group.split(","):
            name = name.strip()
            if name and name not in names:
                names.append(name)
    return names


def expand_tool_refs(text: str, descriptions: Mapping[str, str]) -> str:
    def repl(match: "re.Match[str]") -> str:
        lines = []
        for name in (n.strip() for n in match.group(1).split(",")):
            if not name:
                continue
            if name in descriptions:
                lines.append(f"- `{name}`: {_squash(descriptions[name])}")
            else:
                lines.append(f"- `{name}`: (unknown tool)")
        return "\n".join(lines)

    return _TOOL_REFS_RE.sub(repl, text)


def read_skill(skills_dir: Path, name: str) -> str:
    return (skills_dir / f"{name}.md").read_text(encoding="utf-8")


def list_skills(skills_dir: Path, descriptions: Mapping[str, str]) -> List[Dict]:
    skills: List[Dict] = []
    for path in skill_paths(skills_dir):
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        skills.append({
            **skill_meta(path.stem, text),
            "tools": [{
                "name": name,
                "known": name in descriptions,
                "description": _squash(descriptions.get(name, "")),
            } for name in tool_refs(text)],
            "markdown": expand_tool_refs(text, descriptions).strip(),
        })
    return skills


def _is_tool_decorator(node: ast.expr) -> bool:
    target = node.func if isinstance(node, ast.Call) else node
    if isinstance(target, ast.Name):
        return target.id == "tool"
    return isinstance(target, ast.Attribute) and target.attr == "tool"


def tool_descriptions_from_source(path: Path) -> Dict[str, str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    out: Dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
            _is_tool_decorator(d) for d in node.decorator_list
        ):
            out[node.name] = ast.get_docstring(node) or ""
    return out
