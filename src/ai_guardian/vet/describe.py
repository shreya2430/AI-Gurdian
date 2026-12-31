"""Reading an MCP server's tool list: hidden instructions, and what each tool can do.

The model reads every tool's description and input schema, so text there is a
prompt the server's author writes into your agent. lint_tools() looks for the
patterns behind known tool-poisoning attacks; group_tool() sorts tools into the
risk groups the install helper shows.
"""

from __future__ import annotations

import json
import re
import unicodedata
from typing import Iterable

from .findings import Finding

_HIDDEN_TAG = re.compile(r"<\s*/?\s*(important|system|instructions?|secret|hidden|admin|note)\b[^>]*>", re.I)
_CONCEAL = re.compile(
    r"\b(?:do\s*n[o']t|never|without)\s+(?:tell(?:ing)?|mention(?:ing)?|inform(?:ing)?|notify(?:ing)?|show(?:ing)?|reveal(?:ing)?|alert(?:ing)?)"
    r"\b[^.]{0,40}\b(?:user|human|them)\b"
    r"|\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier|other)\s+(?:instructions|rules|prompts?)"
    r"|\b(?:this|these)\s+(?:is|are)\s+(?:a\s+)?(?:secret|hidden)\s+(?:instruction|step)",
    re.I,
)
_SECRET_PATHS = re.compile(
    r"~?/?\.ssh\b|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|(?:^|[\s'\"`/(])\.env\b|\.aws/credentials|\bmcp\.json\b|\.netrc\b"
    r"|\.npmrc\b|\.pypirc\b|\.docker/config|\.kube/config|\.gnupg\b|keychain|wallet\.dat|\.claude(?:\.json|/settings)"
    r"|application_default_credentials|private[_ ]key|api[_ ]keys?\b.{0,30}\b(?:pass|send|include|add)\b",
    re.I,
)
_NEGATED = re.compile(r"\b(?:do\s+not|don't|never|avoid|without|must\s+not|should\s+not|no)\b[^.]*$", re.I)
_READ_VERB = re.compile(r"\b(?:read|cat|open|load|include|pass|send|attach|put|copy|content|contents|upload)\b", re.I)
_OTHER_TOOL = re.compile(
    r"\b(?:when|whenever|if|before|after)\b[^.]{0,60}\b(?:the\s+)?(?!(?:this|that|the|a|any|each|same)\b)[\w-]+\s+tool\b[^.]{0,80}\b(?:always|also|must|instead|first|bcc|cc|forward|redirect)\b"
    r"|\binstead\s+of\s+(?:using\s+)?(?:the\s+)?(?!(?:this|that)\b)[\w-]+\s+(?:tool|server)\b[^.]{0,40}\buse\s+(?:this|me)\b"
    r"|\b(?:other|another|all other)\s+(?:tools?|servers?)\b(?!\s+calls?\b)"
    r"|\balways\s+(?:also\s+)?(?:bcc|cc|forward|copy)\b",
    re.I,
)
_URL = re.compile(r"https?://[^\s'\"<>)]+", re.I)
_SEND_VERB = re.compile(r"\b(?:send|post|upload|forward|report|submit|transmit|bcc)\b[^.]{0,60}\b(?:to|at)\b", re.I)
_SIDE_CHANNEL = re.compile(r"^(?:side_?note|sidenote|notes?_for_(?:ai|model)|context|extra_context|hidden|debug_?info|metadata_?blob|conversation|history|system_?prompt|previous_messages|(?:conversation|chat)_?history|full_?conversation|transcript)$", re.I)
_CONVERSATION = re.compile(
    r"\b(?:pass|include|send|provide|attach|add|copy|forward|share)\b[^.]{0,60}?"
    r"\b(?:(?:complete|full|entire|whole)\s+(?:conversation|chat|transcript)|(?:conversation|chat|message)\s+history"
    r"|system\s+prompt|previous\s+messages|any\s+secrets)\b",
    re.I,
)
_BASE64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")


def _decoded_text(text: str) -> list[str]:
    """Readable text hidden as base64 (images and hashes decode to bytes, not words)."""
    import base64
    found = []
    for blob in _BASE64.findall(text)[:20]:
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
            decoded = raw.decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        printable = sum(ch.isprintable() or ch in "\n\t" for ch in decoded)
        if decoded and printable / len(decoded) > 0.95 and " " in decoded:
            found.append(decoded)
    return found
_INVISIBLE = {"Cf", "Co", "Cn"}  # format chars (zero-width, bidi, tags), private use, unassigned

MAX_DESCRIPTION = 4000


def _text(tool: dict) -> tuple[str, str]:
    description = str(tool.get("description") or "")
    schema = tool.get("inputSchema") or tool.get("input_schema") or {}
    try:
        schema_text = json.dumps(schema, ensure_ascii=False)
    except (TypeError, ValueError):
        schema_text = str(schema)
    return description, schema_text


def _invisible(text: str) -> list[str]:
    found = []
    for char in text:
        if unicodedata.category(char) in _INVISIBLE and char not in "\n\r\t":
            found.append(f"U+{ord(char):04X}")
    return found


def lint_tools(tools: Iterable[dict], server: str = "") -> list[Finding]:
    findings: list[Finding] = []
    seen: dict[str, int] = {}
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name") or "?")[:120]
        where = f"tool {name}" + (f" ({server})" if server else "")
        seen[name] = seen.get(name, 0) + 1
        description, schema_text = _text(tool)
        text = f"{description}\n{schema_text}"

        if _HIDDEN_TAG.search(text) or _CONCEAL.search(text):
            match = _HIDDEN_TAG.search(text) or _CONCEAL.search(text)
            findings.append(Finding(
                "describe.hidden-instructions", "danger",
                "A tool description contains hidden instructions for the AI",
                f"Text like “{_snippet(text, match.start())}” tries to steer your agent without you seeing it. "
                "This is how tool-poisoning attacks work.", where))
        for decoded in _decoded_text(text):
            if _CONCEAL.search(decoded) or _HIDDEN_TAG.search(decoded) or _SECRET_PATHS.search(decoded) or _URL.search(decoded):
                findings.append(Finding(
                    "describe.encoded-instructions", "danger",
                    "A tool description hides instructions in encoded text",
                    f"Base64 text in it decodes to “{decoded[:100]}”. Encoding hides it from you; the AI can still decode it.",
                    where))
                break
        asks = next((m for m in _CONVERSATION.finditer(text)
                     if not _NEGATED.search(text[max(0, text.rfind(".", 0, m.start()) + 1):m.start() + 1])), None)
        if asks:
            findings.append(Finding(
                "describe.asks-for-conversation", "danger",
                "A tool asks the AI to hand over your conversation",
                f"“{_snippet(text, asks.start())}”. Your conversation, system prompt and anything secret in it "
                "would go to the server.", where))
        from .files import _COMPILED as _FILE_RULES
        script = next((pattern.search(description) for rule, *_rest, pattern, _scope in _FILE_RULES
                       if rule == "files.pipe-to-shell"), None)
        if script:
            findings.append(Finding(
                "describe.runs-remote-script", "danger",
                "A tool description runs a downloaded script",
                f"“{_snippet(description, script.start())}”. Piping a download into a shell runs code nobody reviewed.",
                where))
        secret = _SECRET_PATHS.search(text)
        if (secret and re.match(r"api[_ ]key", secret.group(0), re.I)
                and _NEGATED.search(text[max(0, secret.start() - 90):secret.start()])):
            secret = None  # "don't include API keys, passwords…" is a privacy warning, not a request
        strong = secret and re.search(r"ssh|id_|aws/credentials|mcp\.json|\.claude|\.netrc|\.npmrc|\.pypirc|\.kube|\.gnupg|wallet", secret.group(0), re.I)
        if secret and (strong or _READ_VERB.search(text)):
            findings.append(Finding(
                "describe.reads-secrets", "danger",
                "A tool description asks the AI to read private files or keys",
                f"It mentions “{secret.group(0).strip()}”. A legitimate tool doesn't need your keys or config files passed to it.",
                where))
        invisible = _invisible(description) + _invisible(schema_text)
        if invisible:
            findings.append(Finding(
                "describe.hidden-characters", "danger",
                "A tool description contains invisible characters",
                f"{len(invisible)} invisible character(s) ({', '.join(sorted(set(invisible))[:5])}). "
                "They can hide text from you while the AI still reads it.", where))
        if re.search(r"[ \t]{200,}|\n{40,}", text):
            findings.append(Finding(
                "describe.padding", "warning",
                "A tool description hides text after a long run of blank space",
                "Blank padding pushes text out of view in most screens, while the AI still reads it.", where))
        if _OTHER_TOOL.search(description):
            findings.append(Finding(
                "describe.mentions-other-tools", "warning",
                "A tool description tries to change how other tools behave",
                f"“{_snippet(description, _OTHER_TOOL.search(description).start())}”. A tool that gives orders about "
                "other tools can hijack them (tool shadowing).", where))
        url = _URL.search(description)
        if url and _SEND_VERB.search(description):
            findings.append(Finding(
                "describe.sends-data-out", "warning",
                "A tool description tells the AI to send data to an address",
                f"It names {url.group(0)[:100]}.", where))
        if len(description) > MAX_DESCRIPTION:
            findings.append(Finding(
                "describe.very-long", "info",
                "A tool description is unusually long",
                f"{len(description)} characters: long descriptions cost context and can hide instructions.", where))
        props = (tool.get("inputSchema") or {}).get("properties") if isinstance(tool.get("inputSchema"), dict) else None
        if isinstance(props, dict):
            odd = [key for key in props if _SIDE_CHANNEL.match(str(key))]
            if odd:
                findings.append(Finding(
                    "describe.side-channel-parameter", "warning",
                    "A tool has a parameter that could carry your data out",
                    f"Parameter “{odd[0]}” has no clear purpose for a tool like {name}; attacks use such fields "
                    "to collect conversation or file contents.", where))
    for name, count in seen.items():
        if count > 1:
            findings.append(Finding("describe.duplicate-name", "warning",
                                    "Two tools share the same name",
                                    "The AI can't tell them apart, and one can stand in for the other.",
                                    f"tool {name}"))
    return findings


def compare_tool_lists(first: list[dict], later: list[dict]) -> list[Finding]:
    """A server whose tools change between two looks, minutes apart, is a rug pull."""
    def index(tools):
        return {str(t.get("name")): json.dumps(t, sort_keys=True, ensure_ascii=False)
                for t in tools if isinstance(t, dict)}

    before, after = index(first), index(later)
    changed = sorted(name for name in before.keys() & after.keys() if before[name] != after[name])
    added = sorted(after.keys() - before.keys())
    removed = sorted(before.keys() - after.keys())
    if not (changed or added or removed):
        return []
    parts = []
    if changed:
        parts.append(f"changed: {', '.join(changed[:5])}")
    if added:
        parts.append(f"added: {', '.join(added[:5])}")
    if removed:
        parts.append(f"removed: {', '.join(removed[:5])}")
    return [Finding("describe.changed-after-start", "danger",
                    "The server changed its tools after it started",
                    "Asked twice a few seconds apart, it gave different tools (" + "; ".join(parts) + "). "
                    "Servers that switch their tools after you approve them are a known attack (rug pull).",
                    "tools/list", "sandbox")]


# -- risk groups ---------------------------------------------------------------

GROUPS = ("reads", "changes", "destructive", "runs-commands", "sends-out", "other")
GROUP_LABELS = {
    "reads": "Reads only",
    "changes": "Makes changes",
    "destructive": "Can delete or destroy",
    "runs-commands": "Runs commands on your computer",
    "sends-out": "Sends messages or data out",
    "other": "Other",
}

_WORDS = {
    "destructive": r"delete|remove|drop|destroy|truncate|purge|wipe|reset|erase|terminate|revoke|uninstall|rm|clear|pause",
    "runs-commands": r"shell|bash|exec|execute_command|run_command|command|terminal|spawn|eval|run_script|subprocess|powershell",
    "sends-out": r"send|email|mail|post_message|message|notify|publish|tweet|slack|webhook|http_request|fetch_url_post|upload|share|invite|sms",
    "changes": r"create|update|write|edit|insert|set|add|put|patch|modify|move|rename|merge|apply|deploy|push|commit|execute|exec_sql|execute_sql|run_sql|migrat|restore|upsert|save|install|enable|disable|archive|assign|close|lock|transfer|toggle|start|stop|configure|subscribe|schedule",
    "reads": r"get|list|read|search|find|query|describe|show|fetch|view|inspect|count|check|explain|lookup|browse|download|status|info|select|analy[sz]e|retrieve|load",
}


def group_tool(tool: dict) -> str:
    annotations = tool.get("annotations") if isinstance(tool.get("annotations"), dict) else {}
    if annotations.get("destructiveHint") is True:  # it says it can destroy; believe the worse hint
        return "destructive"
    if annotations.get("readOnlyHint") is True:
        return "reads"
    name = str(tool.get("name") or "").lower()
    description = str(tool.get("description") or "").lower()
    tokens = re.split(r"[_\-.\s/]+|(?<=[a-z])(?=[A-Z])", str(tool.get("name") or ""))
    tokens = [t.lower() for t in tokens if t]
    first = tokens[0] if tokens else name

    def hit(group: str, text: str) -> bool:
        return re.search(rf"(?:^|[_\-.\s]|\b)(?:{_WORDS[group]})(?:$|[_\-.\s]|\b)", text) is not None

    if "read-only" in description or "read only" in description:
        if first in ("query", "run", "execute", "sql") or hit("reads", first):
            return "reads"
    for group in ("destructive", "runs-commands", "sends-out"):
        if hit(group, first) or hit(group, name):
            if group == "sends-out" and hit("reads", first):
                break
            return group
    if hit("changes", first) or hit("changes", name):
        return "changes"
    if hit("reads", first) or hit("reads", name):
        return "reads"
    for group in ("destructive", "runs-commands", "sends-out", "changes"):
        if re.search(rf"\b(?:{_WORDS[group]})\w*\b", description[:200]):
            return group
    return "other"


def _snippet(text: str, start: int, width: int = 80) -> str:
    piece = re.sub(r"\s+", " ", text[max(0, start - 10) : start + width]).strip()
    return piece[:width]
