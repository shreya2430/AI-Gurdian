"""Extract tool names/descriptions (and read-only annotations where declared) from MCP server source, without running it.
Usage: python -I extract_tools.py SRC_CACHE OUT_DIR"""
import ast, json, re, sys, glob, os
C, OUT = sys.argv[1], sys.argv[2]
def write(name, tools, origin):
    json.dump({"origin": origin, "tools": tools}, open(os.path.join(OUT, name), "w"), indent=1)
    print(f"{name}: {len(tools)} tools")
def tool(n, d, ro=None):
    t = {"name": n, "description": d, "inputSchema": {"type": "object", "properties": {}}}
    if ro is not None: t["annotations"] = {"readOnlyHint": ro}
    return t
GO_STR = r'"((?:[^"\\]|\\.)*)"'
# GitHub (Go): mcp.Tool{ Name: "x", ... Description: t("KEY", "text") ... ReadOnlyHint: bool }
gh = []
for f in sorted(glob.glob(f"{C}/github-mcp-server/pkg/github/*.go")):
    if f.endswith("_test.go"): continue
    src = open(f).read()
    for m in re.finditer(r'mcp\.Tool\{\s*Name:\s*' + GO_STR + r'([\s\S]{0,1500}?)\n\t\t\}', src):
        body = m.group(2); d = re.search(r'Description:\s*t\(\s*"[A-Z0-9_]+",\s*' + GO_STR, body)
        ro = re.search(r'ReadOnlyHint:\s*(true|false)', body)
        if d: gh.append(tool(m.group(1), bytes(d.group(1), "utf-8").decode("unicode_escape"), ro and ro.group(1) == "true"))
    for m in re.finditer(r'NewTool\(\s*' + GO_STR + r'[\s\S]{0,400}?WithDescription\(t\(\s*"[A-Z0-9_]+",\s*' + GO_STR, src):
        gh.append(tool(m.group(1), bytes(m.group(2), "utf-8").decode("unicode_escape")))
seen = set(); gh = [t for t in gh if not (t["name"] in seen or seen.add(t["name"]))]
write("github.json", gh, "github/github-mcp-server@d4f968c (source extraction)")
# Filesystem (TypeScript): registerTool("name", { title, description: "a" + "b", ...
fs = []
src = open(f"{C}/servers/src/filesystem/server.ts").read()
for m in re.finditer(r'registerTool\(\s*"([a-z_]+)",\s*\{([\s\S]*?)\n\s*(?:inputSchema|outputSchema|annotations)', src):
    d = re.search(r'description:\s*((?:\s*\+?\s*(?:"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|`[^`]*`))+)', m.group(2))
    if d: fs.append(tool(m.group(1), "".join(s[1:-1] for s in re.findall(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|`[^`]*`', d.group(1))).replace("\\n", "\n").replace('\\"', '"')))
write("filesystem.json", fs, "modelcontextprotocol/servers@27190e1 src/filesystem (source extraction)")
# Python servers via AST (no execution)
def py_tools(path):
    out = []; tree = ast.parse(open(path).read())
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "Tool":
            kw = {k.arg: k.value for k in node.keywords}
            if isinstance(kw.get("name"), ast.Constant) and isinstance(kw.get("description"), ast.Constant):
                out.append(tool(kw["name"].value, kw["description"].value))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call) and getattr(dec.func, "attr", None) == "tool":
                    kw = {k.arg: k.value for k in dec.keywords}; d = kw.get("description")
                    desc = d.value if isinstance(d, ast.Constant) else (ast.get_docstring(node) or "")
                    out.append(tool(kw["name"].value if isinstance(kw.get("name"), ast.Constant) else node.name, desc))
    return out
write("fetch.json", py_tools(f"{C}/servers/src/fetch/src/mcp_server_fetch/server.py"), "modelcontextprotocol/servers@27190e1 src/fetch (source extraction)")
write("postgres.json", py_tools(f"{C}/postgres-mcp/src/postgres_mcp/server.py"), "crystaldba/postgres-mcp@03c9b31 (source extraction)")
