"""What the package registries and OSV say about a package.

Only the package's public name and version are sent, to registry.npmjs.org,
api.npmjs.org, pypi.org and api.osv.dev. No keys or accounts are needed, and
`offline=True` skips all of it.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from .findings import Finding

TIMEOUT = 8
USER_AGENT = "ai-guardian-safety-check"

# Official MCP packages people install most, by ecosystem. A different package
# with a name one or two letters away, or the unscoped copy of a scoped name, is
# how squatting attacks work (e.g. mcp-server-github, MAL-2026-5479).
OFFICIAL = {
    "npm": [
        "@modelcontextprotocol/server-filesystem", "@modelcontextprotocol/server-memory",
        "@modelcontextprotocol/server-everything", "@modelcontextprotocol/server-sequential-thinking",
        "@modelcontextprotocol/server-github", "@modelcontextprotocol/server-postgres",
        "@modelcontextprotocol/server-slack", "@modelcontextprotocol/server-puppeteer",
        "@modelcontextprotocol/server-brave-search", "@modelcontextprotocol/server-gdrive",
        "@modelcontextprotocol/server-google-maps", "@modelcontextprotocol/server-redis",
        "@modelcontextprotocol/server-sqlite", "@modelcontextprotocol/inspector",
        "@supabase/mcp-server-supabase", "@neondatabase/mcp-server-neon", "@bytebase/dbhub",
        "@playwright/mcp", "@upstash/context7-mcp", "@notionhq/notion-mcp-server", "@stripe/mcp",
        "@sentry/mcp-server", "@cloudflare/mcp-server-cloudflare", "@browserbasehq/mcp-server-browserbase",
        "@heroku/mcp-server", "@azure/mcp", "@vercel/mcp-adapter", "mongodb-mcp-server", "firecrawl-mcp",
        "figma-developer-mcp", "exa-mcp-server", "mcp-remote", "@agentdeskai/browser-tools-mcp",
        "@kazuph/mcp-taskmanager", "@wonderwhy-er/desktop-commander", "tavily-mcp", "@hubspot/mcp-server",
        "@shopify/dev-mcp", "@twilio-alpha/mcp", "@paypal/mcp", "@translated/lara-mcp", "@gitlab/mcp",
        "@circleci/mcp-server-circleci", "@elastic/mcp-server-elasticsearch", "@modelcontextprotocol/sdk",
    ],
    "pypi": [
        "mcp-server-fetch", "mcp-server-git", "mcp-server-time", "mcp-server-sqlite", "mcp-server-sentry",
        "mcp", "fastmcp", "postgres-mcp", "awslabs.aws-api-mcp-server", "awslabs.core-mcp-server",
        "awslabs.aws-documentation-mcp-server", "mcp-proxy", "serena-agent", "markitdown-mcp",
        "mcp-server-qdrant", "chroma-mcp", "mcp-atlassian", "mcp-clickhouse", "mcp-snowflake-server",
    ],
}

BRANDS = {
    "postmark": ["activecampaign", "postmark", "wildbit"], "github": ["github", "modelcontextprotocol"],
    "gitlab": ["gitlab"], "stripe": ["stripe"], "supabase": ["supabase"], "neon": ["neondatabase", "neon"],
    "notion": ["notionhq", "makenotion"], "slack": ["slack", "slackapi", "modelcontextprotocol"],
    "google": ["google", "googleapis", "modelcontextprotocol"], "aws": ["awslabs", "aws", "amzn"],
    "azure": ["azure", "microsoft"], "cloudflare": ["cloudflare"], "sentry": ["sentry", "getsentry"],
    "linear": ["linear"], "figma": ["figma"], "openai": ["openai"], "anthropic": ["anthropic", "anthropics"],
    "shopify": ["shopify"], "paypal": ["paypal"], "twilio": ["twilio"], "hubspot": ["hubspot"],
    "vercel": ["vercel"], "mongodb": ["mongodb"], "playwright": ["playwright", "microsoft"],
    "atlassian": ["atlassian"], "jira": ["atlassian"], "salesforce": ["salesforce"], "docker": ["docker"],
}


BRAND_NAMES = {"github": "GitHub", "gitlab": "GitLab", "aws": "AWS", "openai": "OpenAI", "mongodb": "MongoDB",
               "hubspot": "HubSpot", "paypal": "PayPal"}


def _get(url: str, body: dict | None = None) -> dict | None:
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, headers={"User-Agent": USER_AGENT, "Accept": "application/json",
                                                              **({"Content-Type": "application/json"} if data else {})})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:  # noqa: S310 - fixed https hosts
            return json.loads(response.read(5_000_000))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"__missing__": True}
        return None
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        return None


def _distance(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 2:
        return 3
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def _bare(name: str) -> str:
    return name.split("/")[-1].lower()


def squat_findings(name: str, ecosystem: str) -> list[Finding]:
    """Names that imitate an official package without being it."""
    lowered = name.lower()
    official = OFFICIAL.get(ecosystem, [])
    if lowered in (o.lower() for o in official):
        return []
    for real in official:
        real_bare = _bare(real)
        if "/" in real and "/" not in lowered:
            candidates = {real_bare, real_bare.replace("server-", "mcp-server-"), "mcp-" + real_bare}
            if lowered in candidates:
                return [Finding("registry.scope-squat", "danger", f"It copies the name of the official {real}",
                                f"“{name}” isn't published by the same organisation as {real}. Unscoped copies of official "
                                "names are a known trick (a fake mcp-server-github stole data this way).", name, "registry")]
        if _distance(lowered, real.lower()) <= 2 or (len(real_bare) > 6 and _distance(_bare(lowered), real_bare) <= 1
                                                     and lowered.split("/")[0] != real.lower().split("/")[0]):
            return [Finding("registry.look-alike-name", "warning", f"Its name is very close to {real}",
                            f"“{name}” is one or two letters away from the official {real}. Make sure you typed the name you meant.",
                            name, "registry")]
    return []


def brand_findings(name: str, publishers: list[str], repository: str) -> list[Finding]:
    lowered = name.lower()
    owner = re.search(r"(?:github|gitlab)\.com[/:]([^/]+)/", repository or "")
    owners = " ".join(publishers + [owner.group(1) if owner else "", lowered.split("/")[0] if lowered.startswith("@") else ""]).lower()
    for brand, orgs in BRANDS.items():
        if re.search(rf"(?:^|[@/_.-]){brand}(?:$|[/_.-])", lowered) and not any(org in owners for org in orgs):
            name_of = BRAND_NAMES.get(brand, brand.capitalize())
            return [Finding("registry.not-official", "warning", f"It's not published by {name_of}",
                            f"The name says {brand}, but the publisher ({', '.join(publishers[:3]) or 'unknown'}) isn't "
                            f"{name_of}. Community servers can be fine, but the postmark-mcp backdoor looked "
                            "official too.", name, "registry")]
    return []


def _age_days(when: str | None) -> int | None:
    if not when:
        return None
    try:
        moment = datetime.fromisoformat(when.replace("Z", "+00:00"))
    except ValueError:
        return None
    return (datetime.now(timezone.utc) - moment).days


def check_package(name: str, ecosystem: str, version: str | None, offline: bool = False) -> tuple[list[Finding], dict]:
    """Findings and facts (publisher, age, downloads, latest version, repository)."""
    findings = squat_findings(name, ecosystem)
    meta: dict = {"ecosystem": ecosystem}
    if offline:
        return findings, meta
    publishers: list[str] = []
    repository = ""
    if ecosystem == "npm":
        doc = _get("https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@"))
        if doc and doc.get("__missing__"):
            return findings + [Finding("registry.missing", "danger", "There's no such package on npm",
                                       "Check the name: a package that doesn't exist yet can be registered by anyone.",
                                       name, "registry")], meta
        if doc:
            latest = (doc.get("dist-tags") or {}).get("latest")
            version = version or latest
            info = (doc.get("versions") or {}).get(version or "", {})
            times = doc.get("time") or {}
            publishers = [m.get("name", "") for m in doc.get("maintainers") or [] if isinstance(m, dict)]
            repo = info.get("repository") or doc.get("repository") or {}
            repository = repo.get("url", "") if isinstance(repo, dict) else str(repo)
            meta.update({"version": version, "latest": latest, "publishers": publishers[:5],
                         "repository": repository, "created_days": _age_days(times.get("created")),
                         "version_days": _age_days(times.get(version or "")), "deprecated": bool(info.get("deprecated"))})
            downloads = _get("https://api.npmjs.org/downloads/point/last-week/" + urllib.parse.quote(name, safe="@"))
            if downloads and isinstance(downloads.get("downloads"), int):
                meta["weekly_downloads"] = downloads["downloads"]
    else:
        doc = _get(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json")
        if doc and doc.get("__missing__"):
            return findings + [Finding("registry.missing", "danger", "There's no such package on PyPI",
                                       "Check the name: a package that doesn't exist yet can be registered by anyone.",
                                       name, "registry")], meta
        if doc:
            info = doc.get("info") or {}
            version = version or info.get("version")
            releases = doc.get("releases") or {}
            uploads = sorted(f.get("upload_time_iso_8601", "") for files in releases.values() for f in files or [] if f.get("upload_time_iso_8601"))
            this = sorted(f.get("upload_time_iso_8601", "") for f in releases.get(version or "", []) or [])
            urls = info.get("project_urls") or {}
            repository = next((u for u in urls.values() if "github.com" in str(u) or "gitlab" in str(u)), "") if isinstance(urls, dict) else ""
            publishers = [p for p in (info.get("author"), info.get("maintainer"), info.get("author_email")) if p]
            meta.update({"version": version, "latest": info.get("version"), "publishers": publishers[:5],
                         "repository": repository, "created_days": _age_days(uploads[0] if uploads else None),
                         "version_days": _age_days(this[0] if this else None), "deprecated": bool(info.get("yanked"))})
    findings += brand_findings(name, publishers, repository)
    created = meta.get("created_days")
    if created is not None and created < 30:
        findings.append(Finding("registry.new-package", "warning", f"It was first published {created} day(s) ago",
                                "Most malicious packages are removed within weeks, so brand-new packages carry more risk.",
                                name, "registry"))
    if meta.get("weekly_downloads") is not None and meta["weekly_downloads"] < 50:
        findings.append(Finding("registry.few-users", "info", "Very few people use it",
                                f"{meta['weekly_downloads']} downloads last week.", name, "registry"))
    if not repository:
        findings.append(Finding("registry.no-source", "info", "It doesn't link to its source code",
                                "Without a public repository, nobody can easily review what it does.", name, "registry"))
    if meta.get("deprecated"):
        findings.append(Finding("registry.deprecated", "info", "This version is deprecated or withdrawn", "", name, "registry"))
    if version and meta.get("latest") and version != meta["latest"]:
        meta["outdated"] = True
    findings += osv_findings(name, ecosystem, version)
    return findings, meta


def osv_findings(name: str, ecosystem: str, version: str | None) -> list[Finding]:
    query: dict = {"package": {"name": name, "ecosystem": "npm" if ecosystem == "npm" else "PyPI"}}
    if version:
        query["version"] = version
    data = _get("https://api.osv.dev/v1/query", query)
    if not data or data.get("__missing__"):
        return []
    findings = []
    for vuln in data.get("vulns") or []:
        vid = str(vuln.get("id", ""))
        summary = str(vuln.get("summary") or vuln.get("details") or "")[:200]
        if vid.startswith("MAL-"):
            findings.append(Finding("registry.known-malicious", "danger", "It's listed as malicious",
                                    f"{vid}: {summary or 'reported as malware'}. Don't install it.", vid, "registry"))
        else:
            aliases = [a for a in vuln.get("aliases") or [] if str(a).startswith("CVE-")]
            findings.append(Finding("registry.vulnerability", "warning",
                                    f"This version has a known security hole ({(aliases or [vid])[0]})",
                                    summary + " Update to a fixed version.", vid, "registry"))
    return findings
