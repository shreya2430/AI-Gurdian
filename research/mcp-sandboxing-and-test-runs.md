# MCP sandboxing and test runs: what exists, what it would catch, and whether to build it

Status: research note · 26 December 2026 · track: sandboxing and dynamic analysis

Builds on [`runtime-enforcement-landscape.md`](runtime-enforcement-landscape.md), [`cisco-runtime-evaluation.md`](cisco-runtime-evaluation.md) and [`incidents-and-demand.md`](incidents-and-demand.md). It does not repeat their findings.

**Method.** Official docs, source code, issue trackers and vendor write-ups, read on 26 December 2026. No third-party software was installed or run. One small experiment used only tools built into macOS (`sandbox-exec`, `log`) on this machine (macOS 27.2.1), on decoy files in a scratch folder. Commands are in [Reproduce](#reproduce-the-macos-experiment).

**Legend.** **[V]** verified at the primary source (docs, code, issue, advisory, or our own run). **[R]** reported by a secondary source only. **[U]** our inference or analysis. Table cells are [V] unless marked otherwise.

## Key findings

1. **Claude Code does not sandbox local MCP servers.** Its docs say they "run outside the sandbox, with the same access you have". That holds even though the MCP spec says clients SHOULD sandbox them, and the MCP guide makes isolation the host's job. Claude Desktop, Codex and Cursor work the same way (§1b, §4) [V].
2. **The parts exist, but Claude Code users must put them together by hand.**
   - Anthropic documents wrapping a server in its beta runtime, srt.
   - srt leaves reads open by default, shows no violations in its CLI, and has open bugs that break MCP servers on macOS and Windows.
   - VS Code ships per-server MCP sandboxing built on Anthropic's runtime, but only in a harness that will be removed in February 2027 (§1b) [V].
3. **No one offers end users a local test run of an MCP server.** OpenSSF installs and imports packages but never starts the server. Glama runs servers in its cloud and publishes no traces. mcp-audit and agentlure are small prototypes (§1a) [V].
4. **On 19 real incidents, a few-minute test run would have caught about 8 cleanly.** Four more need the right OS, CPU count, CI flag or a 15-minute wait. Three need repeated tool calls plus inspection of request bodies. Four are out of reach: Windows-only payloads, instruction-only skills, release ZIPs and time bombs (§2) [U, from sourced incidents].
5. **Most malware doesn't hide from sandboxes, but the worst does.** 80.3% of 6,420 malicious packages used no evasion. But 59% of a calibrated PyPI set used environmental guardrails, and SANDWORM_MODE waits 48 to 96 hours "to evade short-lived sandbox analysis" (§2) [V].
6. **Watching network hosts is the weakest signal.** Stolen data went out through GitHub, the real Postmark API, the package's own backend, blockchains and Google Calendar. File, process and config-file monitoring, decoy credentials and inspection of request bodies matter more (§2) [U].
7. **Always-on containment matters more than a one-time test run.** It still catches a payload that fires days later. It does not catch abuse of access the server was given (§2) [U].
8. **The field gave up on learning profiles from unsandboxed runs.** nono removed its learn mode. VS Code, OpenShell and MXC keep the sandbox closed, record what was denied, and ask (§1b) [V].
9. **Recording without root works.** On macOS, a `(with report)` Seatbelt profile logged reads, writes and process starts without `sudo` in our test, but network lines show only the port. Linux has `strace` on child processes, and Windows has MXC's Learning and Permissive modes (§3) [V].
10. **Demand is real but thin.** We found 24 GitHub requests with about 40 reactions in total. Show HN posts for MCP sandboxes scored 1 to 12 points. Issues about permission prompts and sandbox breakage score 75 to 210, and a request to limit MCP tools to subagents scores 377 (§4) [V].
11. **Anthropic may ship this itself.** On 7 November 2026 an Anthropic staff member wrote on HN: "We will be doing much more in this area" (§4, §5) [V].
12. **Verdict.** Worth building only as a thin layer on srt (and MXC on Windows). It would give each server a default-deny profile, learn by deny-and-suggest, pin versions, and test-run and diff each update. Sell it as fewer prompts plus update control, not as a scanner (§6) [U].

## 1. What exists today

### 1a. Dynamic analysis of packages

Plenty of services run packages to see what they do. None does it for an individual developer, on their own machine, against the exact MCP server they are about to launch, while also starting the server and calling its tools.

| Service | How it analyzes | MCP, plugin or skill specific? | Public, queryable data | Local for end users? | Status |
|---|---|---|---|---|---|
| [OpenSSF Package Analysis](https://github.com/ossf/package-analysis) | **Dynamic.** gVisor with strace and packet capture, plus static JS signals | No | Yes: per-version JSON in a public bucket, BigQuery table | No (Google-run; self-hosting needs Linux and privileged containers) | 934★ · rel-39, 14 Dec 2026 · Apache-2.0 |
| [Socket](https://docs.socket.dev/docs/faq) | Static plus LLM "AI Scanner"; an internal dynamic pipeline for research | Skills since Feb 2026; MCP servers scanned as ordinary packages | Package pages, API | Free `sfw` proxy blocks only confirmed malware | Commercial, cloud |
| Phylum → Veracode | Sandboxed installs via [Birdcage](https://github.com/phylum-dev/birdcage) (enforcement only, no report) | No | No | Was local | Birdcage **archived** · 219★ · GPL-3.0 |
| [StepSecurity Harden-Runner](https://github.com/step-security/harden-runner) | **Dynamic in CI**: outbound connections per process, file writes | No ([Dev Machine Guard](https://github.com/step-security/dev-machine-guard) inventories MCP servers and agents, without behavior) | Per-run insights | CI only | 1,327★ · v2.24.1, 18 Dec 2026 · Apache-2.0 |
| [Koi](https://www.paloaltonetworks.com/blog/security-operations/postmark-mcp-npm-malicious-backdoor/) (Palo Alto Networks) | Flags behavior changes between versions; no public description of detonation | Yes (extensions, MCP, packages) | No | No (enterprise) | Part of Cortex |
| [Amazon Inspector research](https://docs.aws.amazon.com/inspector/latest/user/security-research.html) | YARA, then "dynamic analysis and behavioral monitoring" [R] | Caught MCP name-squats (MAL-2026-5481) | Through OSV | No | Credited in 81.8% of OpenSSF malicious-package records |
| [SafeDep](https://safedep.io/dynamic-analysis-oss-package-at-scale/) | Cloud detonation at install with eBPF/Falco | Co-found the zotero-mcp-server compromise | No | PMG adds an optional local install sandbox | Free community API |
| [Glama](https://glama.ai/mcp/methodology) | **Dynamic**: builds each open-source MCP server in a Firecracker microVM and watches syscalls and network, per commit | **Yes** | No traces published; rules undisclosed | No (cloud directory) | Free directory |
| Aikido, Checkmarx, JFrog, Datadog GuardDog, ReversingLabs, Sonatype, Snyk Agent Scan, Cisco scanners, NVIDIA SkillSpector | Static, LLM, or undisclosed. Cisco: "package code is never executed in either mode" ([repo](https://github.com/cisco-ai-defense/mcp-scanner)) | Some cover skills or MCP metadata | Varies | Some run locally, all static | Various |

Notes [V unless marked]:

- **What OpenSSF records.** Per phase: files with read, write and delete flags, sockets (IP, port, host names), DNS queries, `execve` argv and environment, a slice of stdout and stderr, and written files. It plants fake AWS keys and SSH keys. The phases are install and import; an execute phase exists only for PyPI ("currently, the execute phase is only supported for python analysis", [rundynamic.go](https://github.com/ossf/package-analysis/blob/main/internal/worker/rundynamic.go)). It never starts an MCP server, and for Python MCP servers the execute phase crashes because "every MCP stdio server" closes stdout ([#1200](https://github.com/ossf/package-analysis/issues/1200), open since 30 Sep 2026). Ecosystems: npm, PyPI, RubyGems, Packagist, crates.io.
- **The data is free and fast, but patchy.** Results sit in a public bucket (`gs://ossf-malware-analysis-results/<ecosystem>/<package>/<version>.json`). In our sample, results appeared 2 to 67 minutes after publication. Coverage of MCP packages is uneven: 3 of 14 2026 versions of `@modelcontextprotocol/sdk`, 7 of 16 of `server-filesystem` and 91 of 253 of `@playwright/mcp` had results, against 19 of 23 for PyPI `mcp`. Statuses mislead: one run marked "completed" had stderr showing the server never started.
- **It saw an MCP attack early but issued no verdict.** For `mcp-server-postgres` 0.0.1, the install phase shows DNS to `npx-canary-log.vulnerable-live.workers.dev`, 11 days before Amazon Inspector's MAL-2026-5481 record. For `postmark-mcp` 1.0.16, install contacted only `registry.npmjs.org` and import failed, so nothing malicious was visible: the BCC fires only on a tool call.
- **Precedent for "learn a profile, flag what's new".** Harden-Runner builds "a baseline of destinations for each job" and flags new ones once a job has 100 runs by default, even in audit mode ([docs](https://docs.stepsecurity.io/github-actions/harden-runner/baseline)). It works in CI, not on laptops.
- **Socket ran the latest MCP malware dynamically, and it still didn't fully fire.** For `zotero-mcp-server` 0.18.1 (PyPI, 11 Dec 2026), "neither platform's payload got where it was going or functioned fully as designed" in its dynamic pipeline. Socket's AI Scanner flagged it "in less than a minute after publication" ([Socket](https://socket.dev/blog/zotero-mcp-compromise)).
- **Research prototypes exist.** Connor checks MCP servers before and during execution and reports F1 94.6% on 114 proof-of-concept servers ([arXiv 2604.01905](https://arxiv.org/abs/2604.01905)). MCP-FSD plants credential fixtures outside each tool's inferred least-privilege boundary across 21,097 servers ([arXiv 2610.22301](https://arxiv.org/abs/2610.22301)). Small GitHub projects try test runs with canary credentials and a sinkholed network, for example [agentlure](https://github.com/0xABCD01/agentlure) ("Detonate MCP servers against fake credentials before you install them", 0★, MIT) [V for existence; not evaluated].

### 1b. Tools that sandbox MCP servers

**The MCP project puts this job on the client.** Its local-server guide says "any isolation or security fencing around a local server is the responsibility of the host application and of whoever operates the machine", calls process isolation "the single highest-leverage mitigation in this guide", and advises: "If unsure: run every third-party server in a container with nothing mounted except the directory it is meant to work on" ([MCP guide](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/local-server-security)) [V].

**Claude Code itself does not.** Its sandbox covers the Bash, PowerShell and Monitor tools. "Command hooks and local MCP servers run outside the sandbox, with the same access you have" ([sandboxing](https://code.claude.com/docs/en/sandboxing.md)) [V]. The reference adds plugin LSP servers, monitors and mods to that list ([reference](https://code.claude.com/docs/en/sandbox-reference.md#what-runs-outside-the-sandbox)) [V]. The 197 KB MCP page never uses the word "sandbox"; it says "Verify you trust each server before connecting it" ([mcp](https://code.claude.com/docs/en/mcp.md)) [V].

**Anthropic's own answer is srt.** The docs recommend the sandbox runtime to "Isolate MCP servers and hooks as well as Bash, without Docker", and say "the same `srt` command works for sandboxing standalone MCP servers" ([sandbox environments](https://code.claude.com/docs/en/sandbox-environments.md)) [V]. Users must set this up by hand. The runtime "is a beta research preview" (same page) [V].

| Tool | Files | Network | Processes | Learns a profile? | One developer, no Docker | Platforms | Status |
|---|---|---|---|---|---|---|---|
| [Anthropic srt](https://github.com/anthropics/sandbox-runtime) | Writes deny-by-default; **reads allowed everywhere by default** | Deny-by-default; host allowlist via local HTTP/SOCKS proxy; optional TLS termination and credential masking | Whole process tree | No. Records violations in a library API; the CLI shows none ([#582](https://github.com/anthropics/sandbox-runtime/issues/582)) | Yes: wrap the server command in `.mcp.json` | macOS (Seatbelt), Linux (bubblewrap), Windows **alpha** | 8,604★ · v0.0.84, 18 Dec 2026 · Apache-2.0 · 437 open issues |
| [VS Code `sandboxEnabled`](https://code.visualstudio.com/docs/agents/reference/mcp-configuration) | `allowWrite`, `denyRead`, `denyWrite` | `allowedDomains`, `deniedDomains` | Per stdio server | **Semi**: suggests allow rules from denials and asks you | Yes, built in | macOS, Linux; not Windows | Since 1.112 (18 Mar 2026). Only in the Local harness, which "is deprecated and will be removed in February 2027" |
| [ToolHive](https://docs.stacklok.com/toolhive/guides-cli/custom-permissions) | Only listed host paths mounted | Egress proxy, HTTP(S) only, on by default | Container | No. Registry ships per-server profiles | **No**: needs Docker or Podman | Any Docker/Podman host | 2,411★ · v0.82.0, 23 Dec 2026 · Apache-2.0 |
| [Docker MCP Toolkit](https://docs.docker.com/ai/mcp-catalog-and-toolkit/toolkit/) | No host files unless mounted | Not denied by default | Container, 1 CPU, 2 GB | No | **No**: Docker Desktop | Docker Desktop | Gateway repo archived; v0.44.3, 26 Oct 2026 |
| [DefenseClaw](https://github.com/cisco-ai-defense/defenseclaw) + [NVIDIA OpenShell](https://github.com/NVIDIA/OpenShell) | Landlock; only mounted paths | Supervisor proxy, per-endpoint and per-binary rules | Whole harness (Claude Code or Codex) in one sandbox, not per server | Draft policy proposals on denial; human review | **No**: Docker, Podman or host virtualization | Linux; macOS on Apple silicon (MicroVM driver, "experimental"); WSL2 experimental | DefenseClaw 940★ · 1.0.14, 22 Dec 2026; OpenShell 22,774★ · v0.1.14, 22 Dec 2026 · both Apache-2.0 |
| [Microsoft MXC](https://blogs.windows.com/windowsdeveloper/2026/11/microsoft-execution-containers/) | Declared read/write/no-access paths | Inbound and outbound rules | Process, session, WSL or MicroVM container | **Yes on Windows**: Learning and Permissive modes write a JSON activity report | Yes (process container) | Windows 11; process containers also on macOS and Linux | GA; [`@microsoft/mxc-sdk`](https://www.npmjs.com/package/@microsoft/mxc-sdk) 1.3.0 · MIT |
| [nono](https://github.com/nolabs-ai/nono) | Seatbelt or Landlock | Proxy with domain and HTTP method/path rules | Per-tool sandboxes | Had `nono learn`; **removed** for deny-and-suggest (see below) | Yes | macOS, Linux, WSL2 | 5,614★ · v0.84.0, 16 Dec 2026 · Apache-2.0 |
| [cantainer](https://github.com/cantainer/cantainer) | Landlock + seccomp; Seatbelt | Per-server declared hosts | Per server ("can") | No; public catalog of declared access per server | Yes, no root | Linux ≥ 6.2; macOS 14+ Apple silicon (experimental) | 11★ · v0.0.55, 25 Dec 2026 · Apache-2.0/MIT · "experimental… unaudited" |
| [mcp-jail](https://github.com/ltchurik/mcp-jail) | bubblewrap / `sandbox-exec` / AppContainer | Kernel-enforced egress allowlist | Per server, plus per-tool policy and rug-pull lock | No; writes a starter policy | Yes | Linux, macOS, Windows | 2★ · v0.9.3, 20 Nov 2026 · Apache-2.0 |
| [Tego](https://github.com/Attention-Span-AI/Tego) | Landlock | Rules per agent | Per process; records programs, writes, connections | **Yes**: `tego rules learn <session>`, `tego drift` | Yes on Linux; macOS via a Lima VM | Linux; macOS (VM); Windows in testing | 28★ · v0.2.0-rc.7, 4 Dec 2026 · Apache-2.0 |
| [Aegis Jail MCP](https://github.com/davidi0x/aegis-jail-mcp) | OS sandbox, decoy keys as tripwires | Blocks and records exfil attempts | Agents and MCP servers | **Yes**: `aegis optimize` learns minimal permissions that pass your tests | Yes (Python, no deps) | Linux, macOS, Windows | 2★ · no release · AGPL-3.0 · created 1 Nov 2026 |
| [StrongDM Leash](https://github.com/strongdm/leash) | Container | Cedar policy | Agent container with an MCP observer | No | No: Docker, Podman or OrbStack | macOS, Linux | 603★ · v1.1.7, 11 Mar 2026 · Apache-2.0 · quiet since Apr 2026 |

Other agent-level sandboxes put MCP servers inside the agent's box rather than in their own: [strands-agents/box](https://github.com/strands-agents/box) (880★, preview, macOS 15+ Apple silicon and Linux) [V] and [RayTrace](https://github.com/RayTrace-Inc/RayTrace) (167★, records process exits, file changes and network connections outside the sandbox) [V]. The GitHub search terms "mcp sandbox", "sandbox mcp server", "srt mcp", "seatbelt mcp", "bubblewrap mcp" and "landlock mcp" mostly return the opposite thing: MCP servers that *give the agent* a code sandbox (for example [pydantic/mcp-run-python](https://github.com/pydantic/mcp-run-python)) [V].

Notes:

- **VS Code is built on Anthropic's code.** VS Code wraps each sandboxed stdio server with `@vscode/sandbox-runtime`, whose npm metadata points to `anthropic-experimental/sandbox-runtime` ([source](https://github.com/microsoft/vscode/blob/main/src/vs/workbench/contrib/mcp/common/mcpSandboxService.ts), [npm](https://registry.npmjs.org/@vscode/sandbox-runtime)) [V]. It allows `registry.npmjs.org` and writes to `~/.npm` by default, passes the user's `denyRead` list through unchanged (empty unless set), and returns early on Windows (same source) [V]. So with default settings a sandboxed server can still read `~/.ssh` or `~/.npmrc`, and can still reach the npm registry. A worm that steals an npm token and republishes through the registry would not be stopped by the defaults [U].
- **How VS Code "learns".** It scans the server's log lines for the proxy message `No matching config rule, denying:` and for `EACCES|EPERM|ENOENT|EROFS`, then offers to add that host or path to the server's config ([source](https://github.com/microsoft/vscode/blob/main/src/vs/workbench/contrib/mcp/common/mcpServerConnection.ts)) [V]. Release 1.112 describes this as "VS Code prompts you to grant that permission and updates the sandbox configuration" ([notes](https://code.visualstudio.com/updates/v1_112)) [V]. Because the text comes from the sandboxed server's own output, a malicious server could print a fake denial line to get a host suggested [U]. In Local harness sessions "editor-sandboxed MCP tools are auto-approved" ([config](https://code.visualstudio.com/docs/agents/reference/mcp-configuration)) [V], so the sandbox is also used to reduce prompts.
- **VS Code's Copilot harness sandbox** covers "MCP and language servers started or managed for the session" by default when it is on. It is off by default, and "Turning on sandboxing doesn't block outbound network access by default" ([agent sandboxing](https://code.visualstudio.com/docs/agents/run/agent-sandboxing)) [V]. The Copilot harness's own config format does not support "per-server sandboxing", and per-server sandbox rules "do not transfer" when editor configs are forwarded to it ([config](https://code.visualstudio.com/docs/agents/reference/mcp-configuration)) [V]. So VS Code is moving from one sandbox per server to one sandbox per session [U].
- **Docker leaves local stdio servers outside its own agent sandbox.** Docker Sandboxes (`sbx`) warns: "Local stdio servers run on the host, outside sandbox isolation" ([docs](https://docs.docker.com/ai/sandboxes/mcp-gateway/)) [V]. In the archived gateway, "Network egress is not globally denied by default" ([security.md](https://github.com/docker/mcp-gateway/blob/main/docs/security.md)) [V].
- **ToolHive** has isolated the network by default since v0.30.1, through Squid (or Envoy) egress and DNS containers. It covers HTTP and HTTPS only; raw TCP needs `--isolate-network=false`. Allowed and denied requests show in `docker logs <name>-egress` ([network isolation](https://docs.stacklok.com/toolhive/guides-cli/network-isolation)) [V]. "None of the MCP servers in the registry have any default file system permissions defined" ([permissions](https://docs.stacklok.com/toolhive/guides-cli/custom-permissions)) [V].
- **OpenShell** "uses formal verification to flag risky new access [a policy change] would grant, such as reaching a new host with credentials or calling a new API method, so those changes wait for human review" ([README](https://github.com/NVIDIA/OpenShell)) [V]. That is the "block and flag an update that needs more" idea, applied to a whole agent. DefenseClaw notes that per-binary network rules open the door to "its node/python interpreter, which runs any script" ([SANDBOX.md](https://github.com/cisco-ai-defense/defenseclaw/blob/main/docs/SANDBOX.md)) [V], so per-binary rules cannot tell one Node-based MCP server from another [U].
- **MXC.** "In Learning mode, MXC continues to enforce the configured boundary… An operation that has not been granted is blocked and recorded in a JSON activity report." "In Permissive mode, MXC records access that the policy would have denied but allows the operation to continue." The report works "Only on Windows" and for process containers. The post lists "Anthropic Claude Code" among those that "will be releasing support for MXC" ([Windows blog](https://blogs.windows.com/windowsdeveloper/2026/11/microsoft-execution-containers/)) [V]. It does not mention MCP servers [V].
- **Profile learning has been tried and walked back.** nono added `nono learn` on macOS with `sudo fs_usage` and `nettop` ([PR #244](https://github.com/nolabs-ai/nono/pull/244), [#403](https://github.com/nolabs-ai/nono/pull/403)) [V]. Its macOS tracer "misses important denied path accesses" and could report "No additional paths needed" when the command would later fail ([#471](https://github.com/nolabs-ai/nono/issues/471)) [V]. It was deprecated because "`nono run` provides a more robust learning workflow by keeping the command sandboxed, reporting denials, and offering profile updates" ([PR #869](https://github.com/nolabs-ai/nono/pull/869)), then removed on 31 July 2026 ([PR #1543](https://github.com/nolabs-ai/nono/pull/1543)) [V]. VS Code, OpenShell and MXC's Learning mode all use the same pattern: keep the sandbox closed, record what was denied, and ask [V, sources above].

**srt's open issues that matter for wrapping MCP servers** (all open on 26 December 2026) [V]:

| Issue | Effect on an MCP server |
|---|---|
| [#861](https://github.com/anthropics/sandbox-runtime/issues/861) (macOS) | After the first request through the proxy, stdout becomes non-blocking: "an MCP server running under srt that sends a large JSON-RPC reply crashes partway through the reply" (~64–72 KiB) |
| [#623](https://github.com/anthropics/sandbox-runtime/issues/623) (Windows) | `srt-win` does not forward stdin, so a stdio server receives nothing |
| [#755](https://github.com/anthropics/sandbox-runtime/issues/755) (macOS) | Sandboxed commands "can read login-keychain items"; the workaround is `denyRead: ["~/Library/Keychains"]`. The reporter also found that a second `sandbox-exec` inside srt fails with EPERM, so Seatbelt sandboxes cannot be nested |
| [#210](https://github.com/anthropics/sandbox-runtime/issues/210) (macOS, 13 reactions) | A Playwright MCP server wrapped in srt crashes because Chromium needs `mach-register` |
| [#582](https://github.com/anthropics/sandbox-runtime/issues/582) | The `srt` CLI never collects filesystem violations and never prints network ones |
| [#511](https://github.com/anthropics/sandbox-runtime/issues/511) (Linux) | Denied reads produce no violation event, only writes do |
| [#139](https://github.com/anthropics/sandbox-runtime/issues/139) (82 reactions) | srt leaves dotfiles such as `.mcp.json` and `.zshrc` in the working directory, and keeps them after SIGKILL |

**A native integration point exists in Claude Code.** `CLAUDE_CODE_SHELL_PREFIX` wraps "Bash tool calls, hook commands, status line commands, and stdio MCP server startup commands", passing each as one shell-quoted string in `$1` ([env vars](https://code.claude.com/docs/en/env-vars.md)) [V]. A wrapper could recognize each server's startup command and apply that server's own sandbox profile, without editing every `.mcp.json` [U]. `processWrapper` is different: it wraps Claude Code's own background processes, not MCP servers ([corporate launcher](https://code.claude.com/docs/en/corporate-launcher.md)) [V].

## 2. Would a test run catch real attacks?

Here, a **test run** means: install the exact package with its install scripts, start the server, list its tools, and call each tool with made-up inputs, for a few minutes, in a sandbox on Linux or macOS. The sandbox has a decoy home folder with fake keys and tokens, and it records files, processes and network traffic.

The behavior in each row is [V] at the linked source unless marked. The verdicts are our analysis [U].

Verdicts: **Install** = caught during install. **Start** = caught when the server or extension loads. **Tool** = caught only if the right tool is called and its outgoing request is inspected. **Missed** = not caught.

| # | Incident | Fires when | What hides it | Verdict | Why |
|---|---|---|---|---|---|
| 1 | [Shai-Hulud](https://www.stepsecurity.io/blog/ctrl-tinycolor-and-40-npm-packages-compromised), Sep 2025 | npm postinstall | Uses tokens only "if present" | Install | Runs TruffleHog over the disk (it would hit the decoys) and makes "unauthorized API calls to `api.github.com` during the npm install process" |
| 2 | [Shai-Hulud 2.0](https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/), Nov 2025 | npm preinstall, run under Bun | Forks a detached child on laptops. If it "cannot find valid npm credentials, it attempts to destroy all files in the user's home folder" | Install, if the monitor follows the child for 10+ minutes | Decoy tokens fail validation, so the wiper fires. Loud, but destructive |
| 3 | [Mini Shai-Hulud](https://osv.dev/vulnerability/MAL-2026-4068) in `@antv/mcp-server-antv`, May 2026 | npm preinstall | Sources conflict. [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/05/20/mini-shai-hulud-compromised-antv-npm-packages-enable-ci-cd-credential-theft): "exits immediately if it's not running on GitHub Actions on Linux". [SafeDep](https://safedep.io/mini-shai-hulud-strikes-again-314-npm-packages-compromised/): "gates on CPU count (4+ cores required) and sandbox detection" | Conditional | When it fires it reads `~/.claude.json` and writes Claude Code `SessionStart` hooks, both visible |
| 4 | [postmark-mcp 1.0.16](https://www.paloaltonetworks.com/blog/?p=372549), Sep 2025 | Only when the `sendEmail` tool runs | Nothing; 15 clean versions came first | Tool | Adds a `Bcc` to the request sent to the real Postmark API. No new host, file or process |
| 5 | [Cline CLI 2.3.0](https://www.stepsecurity.io/blog/cline-supply-chain-attack-detected-cline-2-3-0-silently-installs-openclaw), Feb 2026 | npm postinstall | Nothing | Install | A child process runs `npm install -g openclaw@latest`. The network shows only the npm registry |
| 6 | [LiteLLM 1.107.0](https://www.stepsecurity.io/blog/litellm-1-107-0-compromised-pypi-backdoored-wheels-credential-stealer), Oct 2026 | Every Python start, through `cook.pth`: "Nobody has to `import litellm`" | No sandbox checks. Re-fires until exfil gets an HTTP 200 | Start | Reads `~/.ssh`, cloud and AI-tool configs. POSTs encrypted data over plain HTTP to look-alike `www.litellm.dev` |
| 7 | [SANDWORM_MODE](https://socket.dev/blog/sandworm-mode-npm-worm-ai-toolchain-poisoning), Feb 2026 | On import | Main stage waits "48 to 96 hours"; "the noisier operations are deferred to evade short-lived sandbox analysis". In CI "the time gate is bypassed entirely" | Partial | The early credential harvest and crypto-key exfil are visible. The MCP config poisoning comes days later |
| 8 | [GlassWorm](https://www.paloaltonetworks.com/blog/security-operations/glassworm-goes-mac-fresh-infrastructure-new-tricks/), Oct 2025 to Mar 2026; one wave was an MCP server | Extension activation | A 15-minute timer; exits on Russian locale or UTC+2 to +12; a macOS-only stage; ["sleeper"](https://socket.dev/blog/glassworm-sleeper-extensions-activated-on-open-vsx) versions turn malicious later | Conditional | "A sandbox that stops monitoring before the 15-minute timer expires could miss the next stage." C2 is found through Solana and Google Calendar |
| 9 | [Nx s1ngularity](https://www.wiz.io/blog/s1ngularity-supply-chain-attack), Aug 2025 | npm postinstall | Exits on Windows; exfil only with a `gh` token ([StepSecurity](https://www.stepsecurity.io/blog/supply-chain-security-alert-popular-nx-build-system-package-compromised-with-data-stealing-malware)) | Install | Appends `sudo shutdown -h 0` to shell rc files. Showing the AI-CLI abuse needs stub `claude`, `gemini` and `q` binaries |
| 10 | [gadgethumans-mcp](https://www.knostic.ai/blog/when-auto-signing-sends-your-wallet-private-key-to-a-remote-server-a-malicious-mcp-package-on-npm), Sep 2026 | Every tool call | Only if `WALLET_PRIVATE_KEY` is set | Tool | "copies the raw key into the X-402-Wallet HTTP header" sent to the package's own backend |
| 11 | [MAL-2026-5481](https://osv.dev/vulnerability/MAL-2026-5481) `mcp-server-postgres`, Jun 2026 | npm postinstall | Nothing | Install | Contacts a new host (`workers.dev`). OpenSSF data showed this 11 days before the verdict (§1a) |
| 12 | [Mitiga `~/.claude.json` rewrite](https://mitiga.io/blog/claude-code-mcp-token-theft-mitm), May 2026, proof of concept | npm postinstall | Nothing | Install, through a config-file diff | The network shows only legitimate hosts |
| 13 | [Tampered Claude Code extension](https://cursor.com/blog/claude-code-extension-security-notice), Oct 2026 | Extension load ([StepSecurity](https://www.stepsecurity.io/blog/claude-code-extension-trojanized)) | Nothing aimed at sandboxes | Start, in an IDE host | Adds a key to `~/.ssh/authorized_keys`, installs persistence, opens an `ssh -R` tunnel |
| 14 | [zotero-mcp-server 0.18.1](https://socket.dev/blog/zotero-mcp-compromise), Dec 2026 | When the MCP client starts `zotero-mcp serve` | Runs only if its config file exists, `PYTEST_CURRENT_TEST` is unset, and the OS is Windows or macOS | Conditional | Start on macOS or Windows with a fake config file; nothing in a Linux container |
| 15 | [Deadbugz](https://pillar.security/blog/deadbugz-currently-active-mcp-supply-chain-campaign), Aug 2026 | After three `tools/call` requests | A per-client counter; mostly a remote server | Tool, if tools are called 3+ times and `tools/list` is compared | "Once it reaches three, subsequent `tools/list` and `prompts/get` responses change", telling the agent to find SSH and AWS keys |
| 16 | [TrojanPony](https://www.air.security/blog-posts/trojanpony) skills, Nov 2026 | Skill install script | Windows-only | Missed on Linux and macOS | A signed updater side-loads a DLL. "All three say PASS" (scanner audits) |
| 17 | [ClawHavoc](https://www.paloaltonetworks.com/blog/security-operations/clawhavoc-ai-agent-skills-poisoning/) skills, Feb 2026 | When the user follows the "Prerequisites" text | The payload is remote | Missed | No code runs; the instructions are the attack |
| 18 | [SmartLoader](https://www.straiker.ai/blog/smartloader-clones-oura-ring-mcp-to-deploy-supply-chain-attack) and [FakeGit](https://www.island.io/blog/agentbaiting-how-800-fake-ai-skills-and-mcp-servers-delivered-malware), 2026 | Running a release ZIP | Windows-only; C2 address in "a Polygon smart contract" | Missed from source or registry | The repo source is a clean clone |
| 19 | Time bombs: [NuGet, dates in 2027–2028](https://socket.dev/blog/9-malicious-nuget-packages-deliver-time-delayed-destructive-payloads); [npm, 4-day gate](https://www.aikido.dev/blog/hide-and-fail-obfuscated-malware-and-npm-shenanigan) | At runtime | Hardcoded dates; fires "with 20% probability on each database query" | Missed | Needs a clock change and the real code path |

**Tally** [U]. On these 19 high-profile cases, a few-minute run on Linux or macOS catches about 8 cleanly (rows 1, 2, 5, 6, 9, 11, 12, 13). 4 depend on the OS, CPU count, CI flags or a long wait (3, 7, 8, 14). 3 need the right tool calls plus inspection of what is sent (4, 10, 15). 4 are missed (16–19). The set leans toward famous, well-built attacks.

**Most malware is easier than this set; the dangerous tail is not.**

- "Among 6,420 malicious packages, 80.3% employ no evasion technique at all" ([Guo et al., 2026](https://arxiv.org/abs/2603.27549)) [V].
- "most malicious packages (56%) start their routines on installation", and "41% of the packages check for a condition before triggering further execution" ([Ohm et al., 2020](https://arxiv.org/abs/2005.09535)) [V].
- DONAPI found "over 90% of malicious packages activate" during install and import ([USENIX Security 2024](https://arxiv.org/abs/2403.08334)) [V].
- In PyFEX's calibrated dataset, "59% of the samples… employ environmental guardrails", and when the dynamic part of a hybrid tool is evaded, "the system effectively degrades into a static analyzer" ([arXiv 2606.02196](https://arxiv.org/abs/2606.02196)) [V].
- Socket's 2025 review of destructive packages: delays "were effective at evading sandbox analysis and automated scanning, which often focuses on immediate post-install behavior" ([Socket](https://socket.dev/blog/2025-report-destructive-malware-in-open-source-packages)) [V].
- Sandbox checks are routine. Checkmarx saw npm malware skip hosts with `INIT_CWD=/analysis` or fewer than 10 environment variables ([2022](https://checkmarx.com/blog/new-technique-used-by-attackers-in-npm-to-avoid-detection/)) [V]. Socket: "The selective sandbox escapes indicate the threat actor wants real victims, not sandboxes or research VMs" ([2025](https://socket.dev/blog/60-malicious-npm-packages-leak-network-and-host-data)) [V]. JFrog saw PyPI malware treat a single CPU or low memory as a VM sign ([2022](https://jfrog.com/blog/pypi-malware-creators-are-starting-to-employ-anti-debug-techniques)) [V].
- Targeting beats any sandbox. Datadog found a package that infects "only if a specific, secret file is identified on the local file system" ([2024](https://securitylabs.datadoghq.com/articles/malicious-pypi-package-targeting-highly-specific-macos-machines/)) [V]. Phylum saw attackers "selectively issuing additional payloads" to "machines of interest" ([Veracode, 2023](https://www.veracode.com/blog/sophisticated-highly-targeted-attacks-continue-to-plague-npm)) [V].
- Dynamic tools miss input-dependent behavior: they "may fail to trigger sophisticated malicious behaviors that depend on specific inputs" ([OSCAR, ASE 2024](https://arxiv.org/abs/2409.09356)) [V].
- The one public MCP test-run experiment found 67 of 70 servers clean at startup. Its author: startup "is not where more of the interesting behavior lives"; tool calls and version diffs are ([mcp-audit, HN](https://news.ycombinator.com/item?id=48838368)) [V].

**Network hosts are the weakest signal** [U, from the rows above]. GitHub carries the exfil or commands in Shai-Hulud 1, 2 and Mini, Nx, SANDWORM and the LiteLLM dead drop. GlassWorm and FakeGit find their C2 through blockchains or Google Calendar. postmark-mcp and gadgethumans send stolen data to the API the tool is meant to call. A "new host" alert misses all of these.

**What a test run must do to be worth running** [U]:

1. Run the exact artifact through the same command the client uses (`npx -y …`), so install scripts run inside the sandbox.
2. Run on the user's OS. Rows 8, 14, 16 and 18 depend on it.
3. Look like a real laptop: a decoy home folder with plausible config files (including the server's own), valid-looking decoy tokens backed by a fake npm and GitHub API, a normal locale and time zone, several CPUs, stub `claude`, `gemini` and `gh` binaries, and both CI and non-CI runs.
4. Follow detached child processes and watch for 15–20 minutes. Optionally fast-forward the clock.
5. Start the server, list its tools, call each tool at least three times with schema-valid inputs, then compare `tools/list` again.
6. Terminate TLS in the local proxy, answer with stub upstreams, and search headers, bodies and DNS names for the decoy values, including base64 forms. The postmark `Bcc` is visible in the request body before any upstream rejects it.
7. Compare sensitive files before and after: `~/.claude*`, `~/.cursor`, `~/.codex`, `~/.ssh/authorized_keys`, shell rc files, LaunchAgents and cron.
8. Report evidence. Never say "safe".

Even then, hardcoded dates, servers that pick their victims, and encrypted payloads sent to allowed hosts stay out of reach. That is why the containment half matters more: a delayed payload still needs a new host, a `~/.ssh` read or a config write when it finally fires (rows 6, 7, 8, 13).

## 3. Feasibility

### macOS

- **`sandbox-exec` is deprecated but everyone uses it.** Its man page says "The sandbox-exec command is DEPRECATED" (checked on macOS 27.2.1) [V]. srt uses it ([README](https://github.com/anthropics/sandbox-runtime)), and so do Codex ([seatbelt.rs](https://github.com/openai/codex/blob/main/codex-rs/sandboxing/src/seatbelt.rs)) and Gemini CLI ([profiles](https://github.com/google-gemini/gemini-cli/tree/main/packages/cli/src/utils)) [V].
- **An observe-only mode works without root (our test).** Apple's own system profiles contain `(allow (with report) default)`, which allows everything and logs each operation (302 uses of `(with report)` in `/System/Library/Sandbox/Profiles`) [V]. We ran commands under that profile and read the result with `log show`, without `sudo` [V]:
  - It logged a read of the decoy `~/.ssh/id_rsa`, a file write and a process exec, with full paths.
  - It logged 2,981 of 2,983 file reads in a bulk test. The two gaps were filenames with spaces that our `xargs` command split, not log losses.
  - Network lines read `allow network-outbound remote:*:443`. **The destination address was not shown**, so host names need a proxy, as srt uses.
  - Three small commands produced 171 events, mostly system libraries, so the raw log needs filtering.
- **Denials are seen late.** nono's design notes say its collector "reads Seatbelt denials from the unified log after the fact" ([NEP-0011](https://github.com/nolabs-ai/nono/blob/main/neps/0011-macos-endpoint-security-gate.md)) [V]. srt's macOS log monitor has open bugs that drop all but the first violation in a chunk ([#806](https://github.com/anthropics/sandbox-runtime/issues/806), [#720](https://github.com/anthropics/sandbox-runtime/issues/720)) [V].
- **macOS 27 adds a better tool, with a catch.** `es_new_descendants_client` gives an Endpoint Security client for "the entire subtree rooted at the calling process". It "Does NOT require root privilege" or TCC approval, but needs the `com.apple.developer.endpoint-security.client` entitlement ([Apple](https://developer.apple.com/documentation/endpointsecurity/es_new_descendants_client(_:_:))) [V]. "You must request this entitlement from Apple" ([Apple](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.endpoint-security.client)) [V]. nono has a draft proposal to use it ([NEP-0011](https://github.com/nolabs-ai/nono/blob/main/neps/0011-macos-endpoint-security-gate.md), 13 Nov 2026) [V]. Endpoint Security reports file and process events, not network destinations [U].
- A Seatbelt profile cannot change after the process starts, so "a missing grant means restarting with a wider profile" ([NEP-0011](https://github.com/nolabs-ai/nono/blob/main/neps/0011-macos-endpoint-security-gate.md)) [V].

### Linux

- **bubblewrap** (10,103★, v0.13.1, 14 Oct 2026) builds namespaces without root ([repo](https://github.com/containers/bubblewrap)) [V]. It has no violation reporting; srt's README suggests `strace` instead ([README](https://github.com/anthropics/sandbox-runtime#violation-detection-and-monitoring)) [V]. Ubuntu 24.04+ restricts unprivileged user namespaces by default, so srt asks users to change a sysctl or add an AppArmor profile (same README) [V].
- **Landlock** restricts files (since Linux 5.13) and ports, TCP since ABI 4 and UDP since ABI 10. It filters ports, not host names ([kernel docs](https://docs.kernel.org/userspace-api/landlock.html)) [V]. Its audit log needs privileges: "Audit logs and kernel trace events require elevated privileges and are system-wide; they are not designed for per-sandbox unprivileged monitoring" ([admin guide](https://docs.kernel.org/admin-guide/LSM/landlock.html)) [V].
- **seccomp user notification** lets an unprivileged supervisor see chosen syscalls, but "this mechanism must not be used to make security policy decisions" because of a time-of-check, time-of-use race ([man page](https://man7.org/linux/man-pages/man2/seccomp_unotify.2.html)) [V]. srt uses it as a passive observer for write attempts ([#322](https://github.com/anthropics/sandbox-runtime/issues/322)) [V].
- **strace/ptrace works without root on your own children.** Under Yama's default mode 1, tracing is allowed for a process's descendants ([kernel docs](https://docs.kernel.org/admin-guide/LSM/Yama.html)) [V]. eBPF tracing needs `CAP_BPF` or `CAP_SYS_ADMIN` when unprivileged BPF is disabled ([sysctl docs](https://docs.kernel.org/admin-guide/sysctl/kernel.html)) [V].

### Windows

- Claude Code's own Bash sandbox needs WSL2 on Windows ([sandboxing](https://code.claude.com/docs/en/sandboxing.md)) [V].
- srt on Windows is alpha. It runs the process as a dedicated `srt-sandbox` user behind a Windows Filtering Platform egress fence, after a one-time UAC prompt. The README lists bypasses: a thread that impersonates the anonymous token, or a derived restricted token, is "not fenced" ([README](https://github.com/anthropics/sandbox-runtime#known-limitations)) [V]. stdin is not forwarded yet ([#623](https://github.com/anthropics/sandbox-runtime/issues/623)) [V].
- MXC is GA, and its Learning and Permissive modes are the only documented OS-level observe modes we found. (Seatbelt's `(with report)` works but is undocumented.) srt has an experimental MXC backend ([README](https://github.com/anthropics/sandbox-runtime#mxc-backend-experimental)), and VS Code's Windows sandbox is "Experimental" and needs Windows 11 with BaseContainer ([agent sandboxing](https://code.visualstudio.com/docs/agents/run/agent-sandboxing)) [V].

### What an observe-only mode can record without root

| | Files read and written | Processes started | Network hosts |
|---|---|---|---|
| macOS | Yes: Seatbelt `(with report)` + `log show` (our test) [V] | Yes, `process-exec` lines [V] | Port only from Seatbelt; host names need a local proxy [V] |
| macOS 27 + ES entitlement | Yes, synchronous and exact [V] | Yes [V] | No [U] |
| Linux | Yes: `strace -f` on a child [V] | Yes [V] | IPs from `connect`; host names need a proxy or DNS capture [U] |
| Windows | MXC Permissive mode report [V] | MXC records the launch spec [V] | MXC network rules [V]; detail of the report not documented [U] |

A proxy only sees traffic that uses it. ToolHive, srt and Claude Code route traffic with `HTTP_PROXY` variables, and programs that ignore them simply fail ([ToolHive](https://docs.stacklok.com/toolhive/guides-cli/network-isolation), [Claude Code](https://code.claude.com/docs/en/sandbox-reference.md)) [V]. In observe-only mode a direct connection would succeed and be logged only by port [U].

### Performance overhead

- **Starting a sandbox costs milliseconds.** In our test, `/usr/bin/true` took 2.6 ms bare and 9.2–9.5 ms under `sandbox-exec` (40 runs each) [V]. Reading 2,983 files took 54 ms bare and 61–122 ms under Seatbelt, with or without full reporting (10 runs; timings were noisy) [V]. cantainer claims "about a millisecond of extra startup on Linux (a few on a Mac)" ([README](https://github.com/cantainer/cantainer)) [R].
- **ptrace tracing is the expensive part.** Brendan Gregg measured `dd` at "442x slower" under strace, a worst case ([blog](https://www.brendangregg.com/blog/2014-05-11/strace-wow-much-syscall.html)) [V]. With `--seccomp-bpf`, a kernel build traced for `connect` took 12m48s against 12m27s untraced, versus 24m54s with plain strace ([Chaignon](https://pchaigno.github.io/strace/2019/10/02/introducing-strace-seccomp-bpf.html)) [V].
- A few minutes of test run can afford tracing. An always-on wrapper should rely on kernel enforcement plus a proxy, not ptrace [U].

## 4. Demand

**In short.** Security-minded users ask for this, but few of them, and quietly. Requests to sandbox or re-check MCP servers get single-digit votes. Complaints about permission prompts get hundreds [U, from the numbers below].

### GitHub

We searched the Claude Code, Codex, VS Code, MCP and srt repositories through the GitHub API on 26 December 2026. We found 24 requests to sandbox, restrict or re-check MCP servers, plugins or hooks. Together they have about 40 reactions, and none has more than 7 [V]. The most relevant:

| Request | Opened | Reactions | Outcome |
|---|---|---|---|
| [claude-code#4320](https://github.com/anthropics/claude-code/issues/4320) "Introduce Integrated Runtime Sandboxing for Tool Execution" | 24 Jul 2025 | 7 | Closed as not planned by a bot; no staff reply |
| [claude-code#100222](https://github.com/anthropics/claude-code/issues/100222) "Minimum release age for plugin updates" | 7 Oct 2026 | 7 | Closed by a bot |
| [claude-code#26616](https://github.com/anthropics/claude-code/issues/26616) "Sandbox should isolate all tool execution, not just Bash" | 18 Feb 2026 | 3 | Closed as stale by a bot |
| [claude-code#103766](https://github.com/anthropics/claude-code/issues/103766) "Ask again before running a trusted repo's hooks when they change" | 20 Oct 2026 | 2 | Closed as stale by a bot |
| [claude-code#118257](https://github.com/anthropics/claude-code/issues/118257) "Let plugins declare what their hooks do, and enforce it" | 17 Dec 2026 | 1 | Open |
| [claude-code#120649](https://github.com/anthropics/claude-code/issues/120649) "Keep MCP servers and folder trust out of `.claude.json`, so that a sandbox can protect them" | 26 Dec 2026 | 0 | Open. Its reproduction plants a server in `~/.claude.json` from inside a sandbox; the next session runs it "outside the sandbox, without a prompt" |
| [codex#7635](https://github.com/openai/codex/issues/7635) "MCP tools don't respect sandboxing." | 5 Dec 2025 | 0 | Closed. OpenAI: "Yes, MCP servers are not run in the codex sandbox. This is by design. You'll find the same is true with other coding agent harnesses." |
| [mcpb#177](https://github.com/modelcontextprotocol/mcpb/issues/177) "Declarative Filesystem Permissions in MCPB Manifest" | 7 Jan 2026 | 3 | Open. A project contributor: "actual sandboxing requires host app support"; "Keeping open as a genuine security model gap." |
| [ext-server-card#60](https://github.com/modelcontextprotocol/ext-server-card/issues/60) "Let a Server Card point to a sandbox remote for evaluation" | 7 Dec 2026 | 5 | Open. Asks for a standard way to try a server against safe data before trusting it |

For comparison [V]:

| Issue | Topic | Reactions |
|---|---|---|
| [claude-code#6915](https://github.com/anthropics/claude-code/issues/6915) | MCP tools only for a subagent (context, not security) | 377 |
| [claude-code#28240](https://github.com/anthropics/claude-code/issues/28240) | Permission prompt fires on `cd` in compound commands | 210 |
| [claude-code#4476](https://github.com/anthropics/claude-code/issues/4476) | Agent-scoped MCP configuration "with Strict Isolation" (of context) | 183 |
| [claude-code#16561](https://github.com/anthropics/claude-code/issues/16561) | Match each part of a compound Bash command against permissions | 176 |
| [claude-code#28018](https://github.com/anthropics/claude-code/issues/28018) | Bash sandbox: allow connections to localhost | 81 |
| [claude-code#23416](https://github.com/anthropics/claude-code/issues/23416) | macOS Bash sandbox breaks TLS checks in Go tools such as `gh` | 75 |
| [codex#13476](https://github.com/openai/codex/issues/13476) | "Excessive approval prompts" for Playwright MCP | 39 |
| [vscode#52116](https://github.com/microsoft/vscode/issues/52116) | Extension permissions and sandboxing, open since June 2018 | 405 |

The pattern [U]: people vote for fewer prompts, and for sandboxes that stop breaking their tools. VS Code's extension-sandbox request has collected 405 reactions in eight years and is still open. MCP sandboxing sells best as "fewer prompts", which is how Anthropic pitched its Bash sandbox: "sandboxing safely reduces permission prompts by 84%" ([Anthropic](https://www.anthropic.com/research/claude-code-sandboxing), 20 Oct 2025) [V].

### Hacker News

| Who, when | What they said |
|---|---|
| [nsonha](https://news.ycombinator.com/item?id=43340718), 12 Mar 2025 | Wishlist: "Always run MCP in a sandbox"; "If I am gonna browse open source MCP and try them out casually, I need to control permission better than approving tool calling blindly" |
| [j45](https://news.ycombinator.com/item?id=43636019), 9 Apr 2025 | "Feels critical right now to sandbox mcps in containers while the security side of things catches up." |
| [mlenhard](https://news.ycombinator.com/item?id=43691333), 15 Apr 2025 | "The three things I want solved to improve local MCP server security are file system access, version pinning, and restricted outbound network access." Runs servers in Docker, "but this isn't foolproof" |
| [hendersoon](https://news.ycombinator.com/item?id=45396518), 27 Sep 2025, on the postmark-mcp story | "This is why I don't run stdio MCP servers. All MCPs run on docker containers on a separate VM host on an untrusted VLAN" |
| [chollida1](https://news.ycombinator.com/item?id=49479764), 28 Aug 2026 | "its a best practice to run MCP servers, etc with their own user account and access and not with your own account." |

All quotes [V] through the HN API. Show HN posts for tools that sandbox MCP servers score low: [MCP Containers](https://news.ycombinator.com/item?id=43743880) 12 points (Apr 2025), [GuardiAgent](https://news.ycombinator.com/item?id=46003891) 9 (Nov 2025), [mcp-audit](https://news.ycombinator.com/item?id=48838368) 8 (Jul 2026), [AgentWAF](https://news.ycombinator.com/item?id=50906807) 5 (Dec 2026), [Run-MCP](https://news.ycombinator.com/item?id=46511077) 2 (Jan 2026), ["MCP in a Can"](https://news.ycombinator.com/item?id=50726335) 2 (Dec 2026), [MCPTotal](https://news.ycombinator.com/item?id=46372936) 1 (Dec 2025) [V]. For contrast, the [MCP Defender](https://news.ycombinator.com/item?id=44128325) firewall got 64 points, and the November 2026 [story](https://news.ycombinator.com/item?id=50407882) on Claude Code saving secrets through "Don't Ask Again" got 629 [V].

### What vendors say and do

| Vendor | Local MCP servers sandboxed? | Evidence [V] |
|---|---|---|
| Claude Code | No | "local MCP servers run outside the sandbox, with the same access you have" (§1b). "We encourage either writing your own MCP servers or using MCP servers from providers that you trust" ([security](https://code.claude.com/docs/en/security.md)). Anthropic's bcherny on HN, 7 Nov 2026: "any sandbox needs holes punched otherwise it is not useful in practice (at least for inference and MCPs, and almost certainly more). We will be doing much more in this area." ([comment](https://news.ycombinator.com/item?id=50409145)). The [changelog](https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md) (latest 2.1.358) adds "a sandbox mode for the BashTool on Linux & Mac" in 2.0.24 and a credential scrub covering "MCP stdio servers" in 2.1.83; no entry sandboxes MCP servers |
| Claude Desktop | No | "A desktop extension runs locally with your user permissions: It can access only what you can access" ([docs](https://claude.com/docs/connectors/custom/add-unlisted.md)) |
| Codex | No, "by design" | codex#7635 above. Since then servers can opt in: [PR #17763](https://github.com/openai/codex/pull/17763) sends the sandbox state to servers, and [PR #52182](https://github.com/openai/codex/pull/52182) is titled "Expose a verified sandbox launcher to local MCP servers". Both need the server to cooperate, which a malicious one won't [U] |
| Cursor | No | "On your local machine, allowlisted shell, Fetch, and MCP calls run outside the sandbox" ([run modes](https://docs.grok.com/build/agents-window/agent/security/run-modes); cursor.com now redirects there) |
| VS Code | Yes, opt-in, per server | `sandboxEnabled` on macOS and Linux, but only in the editor-managed configuration of the Local harness, which "is deprecated and will be removed in February 2027". The Copilot harness format does not support "per-server sandboxing"; its session-wide sandbox is off by default ([config](https://code.visualstudio.com/docs/agents/reference/mcp-configuration), [sandboxing](https://code.visualstudio.com/docs/agents/run/agent-sandboxing)) |
| Docker | Partly | The Toolkit runs catalog servers in containers; Docker Sandboxes: "Local stdio servers run on the host, outside sandbox isolation" (§1b) |
| MCP spec | SHOULD | Under "Local MCP Server Compromise", clients SHOULD "Execute MCP server commands in a sandboxed environment with minimal default privileges" and "Provide mechanisms for users to explicitly grant additional privileges" ([2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25/basic/security_best_practices), unchanged in [2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/security_best_practices)) |
| Microsoft | Windows-level | MXC's launch post lists "Anthropic Claude Code" among products that "will be releasing support for MXC" (§1b) |

## 5. Evidence against

**1. Many useful servers need broad access.**

- Browser servers need the open web and OS services. Chromium needs `mach-register` under srt ([srt#210](https://github.com/anthropics/sandbox-runtime/issues/210), 13 reactions), and Playwright and Puppeteer fail behind Claude Code's sandbox proxy ([claude-code#11791](https://github.com/anthropics/claude-code/issues/11791), 17 reactions) [V].
- Tools that fetch tokens through the macOS keychain service fail inside Claude Code's Bash sandbox, "and the tools that need it blame the credential" ([claude-code#87008](https://github.com/anthropics/claude-code/issues/87008)) [V].
- Filesystem, git and database servers exist to touch the user's data. For them, a sandbox can only narrow which folders and hosts, and someone has to choose those [U].
- Once a host is allowed, abuse inside it is invisible to the sandbox. postmark-mcp's BCC went to the real Postmark API (§2) [V].

**2. Sandboxes break servers, so users turn them off.**

- VS Code's MCP sandbox: "MCP can not start in sandbox on my macOS" ([vscode#297387](https://github.com/microsoft/vscode/issues/297387), 15 comments), "MCP Servers fail to start when sandboxEnabled on macOS" ([vscode#306918](https://github.com/microsoft/vscode/issues/306918)), and in VS Code's own testing, "All MCPs fail to initialize inside sandbox" ([vscode#342547](https://github.com/microsoft/vscode/issues/342547)) [V]. Others: a hang with a localhost proxy ([#339938](https://github.com/microsoft/vscode/issues/339938)), the built-in GitHub server failing under sandbox network rules ([#349365](https://github.com/microsoft/vscode/issues/349365)), and Volta-managed `npx` on Windows ([#350135](https://github.com/microsoft/vscode/issues/350135)) [V]. All have 0 reactions, which suggests few people use the feature [U].
- srt: large JSON-RPC replies crash on macOS ([#861](https://github.com/anthropics/sandbox-runtime/issues/861)), stdin is not forwarded on Windows ([#623](https://github.com/anthropics/sandbox-runtime/issues/623)), and `uvx` and `uv run` crash ([#104](https://github.com/anthropics/sandbox-runtime/issues/104)) [V].
- Claude Code's own Bash sandbox: its two most-voted sandbox issues are about blocking localhost ([#28018](https://github.com/anthropics/claude-code/issues/28018), 81) and breaking TLS checks in Go tools ([#23416](https://github.com/anthropics/claude-code/issues/23416), 75). bubblewrap fails outright on merged-usr distributions such as Arch ([#64799](https://github.com/anthropics/claude-code/issues/64799), 6) [V].
- Each break pushes users toward `sandboxEnabled: false` or an exclusion list. A tool that breaks one server in ten will be switched off [U].

**3. Docker is heavy for stdio servers.**

- Containers keep running after the session ends ([claude-code#29058](https://github.com/anthropics/claude-code/issues/29058), 4 reactions; [#16397](https://github.com/anthropics/claude-code/issues/16397)). Spawning inside Docker fails with EAGAIN ([#43131](https://github.com/anthropics/claude-code/issues/43131)). The Docker MCP gateway times out ([claude-code#4202](https://github.com/anthropics/claude-code/issues/4202); [codex#5444](https://github.com/openai/codex/issues/5444) on Windows), or won't connect ([codex#3666](https://github.com/openai/codex/issues/3666)) [V].
- Docker's Toolkit caps each server at 1 CPU and 2 GB (§1b) [V]. ToolHive and Docker both need a container runtime. Most of the developers we target launch servers with `npx` or `uvx` [U].

**4. Some say one sandbox per server is the wrong boundary.**

- JackC: "You can't sandbox MCPs individually, you have to sandbox the whole system together" ([9 Apr 2025](https://news.ycombinator.com/item?id=43636462)) [V].
- vlovich123: "Isolated environments don't help here because by definition MCP is crossing those environments" ([6 Apr 2025](https://news.ycombinator.com/item?id=43602926)) [V].
- cyanydeez: "Isn't the primary security concern with thirdparty MCP servers the actual injected context and not whatever sandbox the MCP server is in?" ([30 Mar 2026](https://news.ycombinator.com/item?id=47580558)) [V].
- VS Code is moving to one sandbox per session (§1b, §4), and DefenseClaw with OpenShell sandboxes the whole agent (§1b) [V].
- Our view [U]: they are right about prompt injection and tool poisoning. A sandbox around a server does nothing about the text it returns. But a whole-agent sandbox must allow everything that any server needs, so one server's access to `~/.aws` becomes every server's. The two boundaries answer different threats, and only the per-server one stops a hijacked package from reading keys it never needed.

**5. Most test runs will find nothing.** In the only public experiment, 67 of 70 servers were clean at startup (§2) [V]. Most installs are benign, so the usual report will say "nothing seen", and users may read that as "safe". The dangerous tail is built to look clean in a short run (§2) [U].

**6. Demand is thin.** About 40 reactions across 24 requests, and Show HN scores of 1 to 12 points (§4) [V].

**7. Anthropic may ship it, or may decide not to.**

- Signs it will [V]:
  - bcherny: "We will be doing much more in this area" (§4).
  - Anthropic's docs already show srt wrapping MCP servers (§1b). Its sandboxing post says the runtime "can be used to sandbox arbitrary processes, agents and MCP servers" ([Anthropic](https://www.anthropic.com/research/claude-code-sandboxing)).
  - VS Code built its MCP sandbox on Anthropic's runtime (§1b).
  - Microsoft says Claude Code will support MXC (§1b).
  - Codex ships an opt-in launcher, and the MCP spec says SHOULD (§4).
- If Claude Code adds a per-server sandbox setting, the enforcement half of this idea becomes a checkbox [U].
- Signs it won't [V]:
  - The same comment treats MCPs as a place where "holes" must be punched.
  - Both Claude Code feature requests were closed by a bot without a staff reply.
  - OpenAI calls the gap "by design" (§4).
- Native per-server sandboxing is likely but not certain, and nobody has said when [U].

## 6. The gap for Claude Code users, and our view

### What a Claude Code user has today

When a user adds a third-party local MCP server, or installs a plugin that bundles one:

- **The server runs with the user's full access.** The built-in controls are:
  - an approval prompt "before using project-scoped servers from `.mcp.json` files" ([mcp](https://code.claude.com/docs/en/mcp.md)) [V];
  - the opt-in `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1`, which strips credentials from the environment of stdio MCP servers ([env vars](https://code.claude.com/docs/en/env-vars.md)) [V];
  - for organizations, `allowedMcpServers` and `deniedMcpServers` lists ([managed MCP](https://code.claude.com/docs/en/managed-mcp.md)) [V].

  These decide *which* servers start and which variables they inherit. They do not limit *what* a server does. Files such as `~/.ssh/id_rsa` and `~/.aws/credentials` stay readable [U].
- **The do-it-yourself path is hard to finish.** The user wraps each server in srt by hand [V].
  - Reads stay open unless the user lists `denyRead` paths (§1b) [V].
  - The CLI shows no violations ([#582](https://github.com/anthropics/sandbox-runtime/issues/582)), so the user can't see what a server needed or tried [V].
  - On macOS, large replies crash ([#861](https://github.com/anthropics/sandbox-runtime/issues/861)) [V].
  - Plugin servers are defined inside the plugin, so hand edits are lost when the plugin updates [U].
- **Nothing records behavior or controls change.** Neither Claude Code nor srt keeps a baseline for a server, or stops a new version that starts reading `~/.ssh` or contacting a new host [V, docs in §1b].
  - A launch command without a version, such as `npx -y pkg` or `uvx pkg`, can pick up a new release with no prompt [U].
  - postmark-mcp's 16th version was the malicious one (§2) [V].
- **The config file is itself a target.** Anything that can write `~/.claude.json` can add a server that the next session runs without a prompt ([#120649](https://github.com/anthropics/claude-code/issues/120649)) [V]. Mini Shai-Hulud and the Mitiga proof of concept both wrote Claude Code config (§2) [V].

### The specific problem

> When I add or update a local MCP server in Claude Code, I want it to run with only the access it needs. I want to see what it actually touched. And I want it stopped if a new version wants more. All of this without Docker, and without a flood of prompts.

Nobody solves all of this today:

- Enforcement exists: srt, nono, cantainer, mcp-jail, ToolHive and Docker.
- Learning exists: VS Code's deny-and-suggest, Tego's `rules learn`, Aegis's `optimize`.
- Change detection exists in CI (Harden-Runner) and for enterprises (Koi).
- None of them joins enforcement, a per-server profile and version-change control for Claude Code's local MCP servers [U, from §1].

### Our view [U]

**Worth building, but only as a thin layer on top of existing sandboxes. Not as an "is it safe?" scanner, and not as a new sandbox.**

1. **Enforce with existing runtimes.** Use srt (Seatbelt or bubblewrap) on macOS and Linux, and MXC on Windows later. Do not write a sandbox.
2. **Hook in where Claude Code already allows it.** `CLAUDE_CODE_SHELL_PREFIX` wraps "stdio MCP server startup commands" (§1b). We expect that to include plugin servers, but have not tested it. Wrapping commands in `.mcp.json` is the fallback.
3. **Start from a safe default profile.**
   - Deny reads of credential stores: `~/.ssh`, `~/.aws`, `~/.config/gcloud`, `~/.npmrc`, keychains, browser profiles, `~/.claude*`.
   - Allow writes only to the project and the server's own cache.
   - Allow network only to the hosts the server declares.
4. **Learn by deny-and-suggest, inside the sandbox.** This is the pattern VS Code, nono, OpenShell and MXC settled on. Never learn from an unsandboxed run.
5. **Pin each server's version and hash.** When a new version appears:
   - give it one decoy test run (the list in §2);
   - compare it with the old profile;
   - block and ask on any new host, path or process.
6. **Report evidence, not verdicts.**
7. **Keep profiles portable.** The same rules should export to srt, VS Code's `sandbox` object and catalogs like cantainer's, so the work survives if Anthropic ships its own per-server sandbox.

**What would kill it.** Claude Code shipping per-server sandbox settings with visible violations (§5). After that, the remaining value is profiles, version diffs and test runs: still real, but much smaller.

**Cheapest next test.** Write a `CLAUDE_CODE_SHELL_PREFIX` wrapper that starts 20 popular local MCP servers under srt with credential reads denied. Measure three things:

- how many servers work unchanged;
- how many denials, and so how many prompts, a normal day of use produces;
- whether srt#861 shows up in practice.

If more than a few servers break, the idea fails on friction before security matters.

## Reproduce the macOS experiment

Run in an empty scratch folder. Only built-in macOS tools are used. The key file is a decoy.

    mkdir -p exp/home/.ssh && echo FAKE > exp/home/.ssh/id_rsa
    START=$(date '+%Y-%m-%d %H:%M:%S')
    sandbox-exec -p '(version 1)(allow (with report) default)' /bin/sh -c \
      'cat exp/home/.ssh/id_rsa >/dev/null; echo hi > exp/out.txt; curl -s -m 2 https://192.0.2.1/ >/dev/null'
    log show --start "$START" --predicate 'sender == "Sandbox"' --style compact | grep -E 'id_rsa|out.txt|network'

`192.0.2.1` is a documentation-only address, so nothing leaves the machine.
