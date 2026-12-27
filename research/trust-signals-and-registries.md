# Trust signals, registries, provenance and change detection

Research for AI Guardian · 22 December 2026 · Track: trust signals, registries, provenance, change detection

Method: official docs, registry APIs and GitHub source were read on 22 Dec 2026. Nothing was installed or run. Tags: **[V]** verified against a primary source (doc, live API response or source code), **[R]** reported by a secondary source only, **[U]** unverified or our inference.

## Summary

1. **Registries mostly verify names, not code.** The official MCP Registry proves control of a namespace (GitHub account or domain). It [does not check who controls a remote URL](https://modelcontextprotocol.io/registry/remote-servers) [V]. Its new OSV malware check [defaults to report-only](https://github.com/modelcontextprotocol/registry/blob/main/internal/config/config.go), and production doesn't override it [V].
2. **Badges and counts are easy to game.** The GitHub org used to impersonate Paperclip in a 2026 skills campaign shows `is_verified: true` for its look-alike domain. The real org shows `false` ([impostor](https://api.github.com/orgs/getpaperclipai), [genuine](https://api.github.com/orgs/paperclipai), [attribution](https://raw.githubusercontent.com/mbrg/mbgsec/main/_posts/2026-08-06-attackers-target-agents-via-the-skill-supply-chain.md)) [V].
3. **Build provenance is the strongest signal, but coverage is patchy.** npm and PyPI expose machine-readable attestations. OpenSSF Scorecard's API returned no data for six popular MCP repos [V].
4. **Default install paths keep moving.** `npx -y` re-resolves the newest version on every launch. Claude Code auto-updates official marketplaces. Skill listings changed after they gained installs [V].
5. **Few tools pin tool definitions locally.** Snyk Agent Scan (formerly Invariant `mcp-scan`) dropped its local state. Trail of Bits archived its pinning wrapper [V].

## 1. Where developers get extensions

| Source | Who can publish | Identity verification | Security scanning | Metadata API |
|---|---|---|---|---|
| **Official MCP Registry** (preview) | Anyone who proves a namespace ([about](https://modelcontextprotocol.io/registry/about)) [V] | GitHub OAuth/OIDC gives `io.github.<user or org>/*`; org namespaces need the **Owner** role. A DNS TXT record or `/.well-known/mcp-registry-auth` file gives `com.example/*` ([auth](https://modelcontextprotocol.io/registry/authentication.md)) [V]. Package binding: npm `mcpName`; `mcp-name:` in the PyPI, NuGet or crates README; OCI label `io.modelcontextprotocol.server.name`. MCPB `fileSha256` is not checked at publish ([package types](https://modelcontextprotocol.io/registry/package-types.md)) [V] | OSV `MAL-*` check at publish (report mode) plus sweeps every 8 h that apply no automated actions. Covers npm, PyPI, NuGet and Cargo, not OCI or MCPB ([PR #1889](https://github.com/modelcontextprotocol/registry/pull/1889), [prod config](https://github.com/modelcontextprotocol/registry/blob/main/deploy/Pulumi.gcpProd.yaml)) [V]. "Assume minimal-to-no moderation" ([policy](https://modelcontextprotocol.io/registry/moderation-policy.md)) [V] | Open REST: `/v0.1/servers`, `updated_since`, `status` ([aggregators](https://modelcontextprotocol.io/registry/registry-aggregators.md)) [V] |
| **GitHub MCP Registry** | Curated. In Oct 2025, inclusion meant publishing upstream, then emailing GitHub ([blog](https://blog.github.com/ai-and-ml/generative-ai/how-to-find-install-and-manage-mcp-servers-with-the-github-mcp-registry/)) [V]. Current process: [U] | Upstream names plus legacy entries. Adds stars, `isInOrganization` and license; 1,405 servers ([API](https://api.mcp.github.com/v0.1/servers?limit=3)) [V] | None claimed ([page](https://github.com/mcp)) [V] | Open, official OpenAPI format [V] |
| **Docker MCP Catalog** | PR to [docker/mcp-registry](https://github.com/docker/mcp-registry), reviewed by Docker [V] | Docker-built `mcp/*` images are cosign-signed with Docker's key, and the gateway verifies them by default. Self-provided images are not verified ([signatures.go](https://github.com/docker/mcp-gateway/blob/main/pkg/signatures/signatures.go), [pull.go](https://github.com/docker/mcp-gateway/blob/main/pkg/gateway/pull.go)) [V] | Review. Docker-built images have provenance and SBOMs. 314 entries; all 234 image entries are digest-pinned ([catalog.json](https://desktop.docker.com/mcp/catalog/v3/catalog.json)) [V] | Catalog JSON or OCI artifact; no documented REST API ([docs](https://docs.docker.com/ai/mcp-catalog-and-toolkit/catalog/)) [V] |
| **Smithery** | Joined Arcade on 5 Aug 2026 ([Arcade](https://arcade.dev/blog/smithery-joins-arcade)). API, CLI and accounts shut down on 31 Oct 2026. Now a public directory with "a curated set of verified servers" ([notice](https://smithery.ai/future)) [V] | Criteria not published [U] | None described [V]. A 2025 path traversal exposed hosting credentials covering more than 3,000 apps ([GitGuardian](https://blog.gitguardian.com/breaking-mcp-server-hosting/)) [R] | `registry.smithery.ai` no longer resolves [V] |
| **Glama** | Maintainers with write or admin access to the repo, via GitHub OAuth. Also ingests the official registry ([methodology](https://glama.ai/mcp/methodology)) [V] | Claims via GitHub, `glama.json`, or domain or endpoint checks ([llms.txt](https://glama.ai/llms.txt)) [V] | Builds each server in a Firecracker microVM, introspects its tools, and watches syscalls and network traffic (rules partly undisclosed) [V]. Offers paid "Boost" placement [V] | Requires an API key (HTTP 401 on [/api/mcp/v1/servers](https://glama.ai/api/mcp/v1/servers)) [V]. Lists 150,142 servers [V] |
| **PulseMCP** | Submissions plus scraping, with manual curation ([API page](https://www.pulsemcp.com/api)) [V] | None described [V] | Lists "security analyses" as an enrichment [V] | v0beta sunset (HTTP 410). v0.1 needs `X-API-Key` [V] |
| **mcp.so** | Anyone through a form; "Listings go live after review" ([site](https://mcp.so/)) [V] | None described [V] | None described [V] | None (`/api/servers` returns 404). Lists 21,305 servers [V] |
| **Claude Code `claude-plugins-official`** | Anthropic and partners. Not open to directory-portal submissions ([publish](https://code.claude.com/docs/en/plugins/publish.md)) [V] | Reserved names load only from `github.com/anthropics/` ([security](https://code.claude.com/docs/en/plugins/security.md)) [V]. 260 of 261 external sources are pinned to a commit `sha` ([marketplace.json](https://github.com/anthropics/claude-plugins-official/blob/main/.claude-plugin/marketplace.json)) [V] | Not stated. Anthropic "cannot verify that they will work as intended or that they won't change" [V] | `marketplace.json` in git [V] |
| **Anthropic directory / Claude Marketplace** | Any paid claude.ai plan ([publish](https://claude.com/docs/directory/publish)) [V] | "Verified" label assigned by Anthropic [V] | Automated validation and a security scan for every plugin version. Connectors default to "Community" after a policy scan. "Verified… isn't a security audit" ([verification](https://claude.com/docs/connectors/verification)) [V] | None public [U] |
| **Third-party Claude marketplaces** | Any git repo containing `.claude-plugin/marketplace.json` [V] | None. "Anthropic doesn't review third-party marketplaces" ([docs](https://code.claude.com/docs/en/plugins/anthropic-marketplaces.md)) [V] | None [V] | git [V] |
| **anthropics/skills** | Anthropic. For "demonstration and educational purposes only" ([README](https://github.com/anthropics/skills)) [V] | GitHub org [V] | Not stated [V] | git; also a plugin marketplace [V] |
| **skills.sh** (Vercel) | Public GitHub repos, probably surfaced through `npx skills` telemetry ([telemetry](https://github.com/vercel-labs/skills/blob/main/docs/troubleshooting.md)) [U] | None [V] | Results from Gen Agent Trust Hub, Socket and Snyk ([audits](https://skills.sh/audits)) [V]. Trail of Bits bypassed all three ([3 Jun 2026](https://blog.trailofbits.com/2026/06/03/the-sorry-state-of-skill-distribution/)) [V] | Not documented [U] |
| **ClawHub** (OpenClaw) | Anyone whose GitHub account passes an age gate ([docs](https://docs.openclaw.ai/clawhub/)) [V] | GitHub login [V] | "Automated checks" with visible scan state, plus moderation [V]. VirusTotal and a guard model, which Trail of Bits bypassed [R] | `/api/v1/skills` and a CLI ([site](https://clawhub.ai/)) [V] |
| **Cursor Marketplace** (Cursor is now "Grok Build") | "A small group of trusted partners"; plugins must be open source ([help](https://docs.grok.com/build/agents-window/help/security-and-privacy/marketplace-security), redirected from cursor.com) [V] | Partner curation [V] | Manual review of every plugin and every update [V] | None found [U] |

Notes:
- Registry names don't reserve URLs, and look-alike leaves are normal. `github-mcp-server` exists under three namespaces ([API](https://registry.modelcontextprotocol.io/v0.1/servers?search=github-mcp-server)) [V]. The registry now rejects npm dist-tags as versions ([PR #1889](https://github.com/modelcontextprotocol/registry/pull/1889)) [V].
- The rebrand from Cursor to Grok Build was reported on 30 Nov 2026 ([newstack](https://thenewstack.io/spacex-cursor-grok-build/)) [R]. The banner is live ([cursor.com](https://cursor.com/grok-4-5)) [V].

## 2. Provenance signals

| Signal | What it proves | How it is faked or limited | Network / offline |
|---|---|---|---|
| **npm provenance + trusted publishing** | A Sigstore-signed SLSA attestation of the source repo, workflow and commit, plus a publish attestation. Exposed as `dist.attestations.url` and `_npmUser.trustedPublisher` ([docs](https://docs.npmjs.com/generating-provenance-statements), [example](https://registry.npmjs.org/-/npm/v1/attestations/mcp-remote@0.19.0)) [V] | Says nothing about whether the code is safe. A compromised repo or CI still produces valid provenance. Only GitHub Actions and GitLab produce it; CircleCI and private repos don't ([trusted publishers](https://docs.npmjs.com/trusted-publishers)) [V] | Fetching needs network. Bundles verify offline with a cached trust root, as ToolHive's embedded roots do ([git.go](https://github.com/stacklok/toolhive/blob/main/pkg/skills/verifier/git.go)) [V] |
| **npm registry signatures** | ECDSA signature over `name@version:integrity`, so the tarball wasn't tampered with ([docs](https://docs.npmjs.com/about-registry-signatures)) [V] | Says nothing about who published it [U] | Keys come from `/-/npm/v1/keys` [V] |
| **PyPI PEP 740 attestations** | The Integrity API returns the publisher's kind, repository, workflow and environment ([docs](https://docs.pypi.org/attestations/), [example](https://pypi.org/integrity/mcp-server-fetch/2026.12.18/mcp_server_fetch-2026.12.18.tar.gz/provenance)) [V] | Only signed by Trusted Publisher identities (GitHub, GitLab, Google Cloud). `mcp` has 148/148 files attested; `markitdown-mcp` has 0/14 ([simple API](https://pypi.org/simple/markitdown-mcp/)) [V] | Network, then cacheable [V] |
| **deps.dev** | Verified SLSA repo and commit, with `SLSA_ATTESTATION` vs `UNVERIFIED_METADATA` relations ([API](https://api.deps.dev/v3/systems/npm/packages/mcp-remote/versions/0.19.0)) [V] | Third-party aggregation [V] | Network [V] |
| **GitHub repo signals** (age, stars, owners) | Activity and continuity | Fake stars are widespread ([arXiv 2412.13459](https://arxiv.org/abs/2412.13459)) [V]. Repos change hands quietly: `mcp-remote` (2.4M downloads/week) moved from `geelen` to `punkpeye`. The handover is acknowledged in its README, and the old repo path now redirects ([packument](https://registry.npmjs.org/mcp-remote), [README](https://github.com/punkpeye/mcp-remote)) [V] | Network [V] |
| **GitHub verified org** (`is_verified`) | Control of *some* domain | The impostor org from Summary item 2 has the badge [V] | Network [V] |
| **OpenSSF Scorecard** | Repo hygiene | HTTP 404 for six popular MCP repos; HTTP 200 for `npm/cli` ([API](https://api.securityscorecards.dev/projects/github.com/modelcontextprotocol/servers)) [V]. Running it yourself needs a GitHub token [U] | Network [V] |
| **Docker signing and attestations** | cosign or Notation signatures. BuildKit adds provenance at `mode=min` by default, with the source repo and revision ([docs](https://docs.docker.com/build/metadata/attestations/)) [V] | Docker Content Trust was retired, with Notary v1 scheduled to shut down on 8 Dec 2026 ([Docker](https://www.docker.com/blog/docker-content-trust-retirement-and-migration-guidance/)) [V]. Unsigned attestations can come from anyone who can push the image [U] | Network; a digest check is local [V] |
| **Download and install counts** | Popularity only | "Download pumping" ([Tenable](https://www.tenable.com/blog/how-cyberattackers-inflate-malicious-package-npm-download-counts)) [R]. skills.sh counters are "not user-unique" ([Zenity write-up](https://raw.githubusercontent.com/mbrg/mbgsec/main/_posts/2026-08-06-attackers-target-agents-via-the-skill-supply-chain.md)) [V] | Network [V] |
| **Typosquat detection** | Name distance from known-good names | npm rejects names that differ only by punctuation, a rule dating from 2017 ([npm blog](https://blog.npmjs.org/post/168978377570/new-package-moniker-rules)) [R]. Look-alike orgs and domains bypass it ([Zenity write-up](https://raw.githubusercontent.com/mbrg/mbgsec/main/_posts/2026-08-06-attackers-target-agents-via-the-skill-supply-chain.md)) [V] | Offline with a bundled list [U] |
| **OSV / GHSA** | Known CVEs and malware: `mcp-remote` CVE-2025-6514, `postmark-mcp` MAL-2025-47604, Paperclip-campaign MAL-2026-10484 and 10869 ([query API](https://google.github.io/osv.dev/post-v1-query/)) [V] | Reactive. No OSV ecosystem for OCI or MCPB ([PR #1889](https://github.com/modelcontextprotocol/registry/pull/1889)) [V], nor for skills or URLs [U] | **Offline**: bulk zips per ecosystem, updated daily (npm is 225 MB) ([bucket](https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip)) [V] |

## 3. Practical recipes

The MCP project says it plainly: "no check proves what a server will do" ([local server security](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/local-server-security)) [V]. These recipes establish identity and integrity, not safety.

**(a) npm or PyPI server run through `npx` or `uvx`**
1. Parse the command and flag unpinned specs. `npx` re-checks the registry with `preferOnline` to "check if a newer version is available" ([libnpmexec](https://github.com/npm/cli/blob/latest/workspaces/libnpmexec/lib/index.js)) [V].
2. Record the exact version and `dist.integrity` (npm) or the file `sha256` (PyPI).
3. Bind identity: registry name → `mcpName`/`mcp-name` → attested repo and workflow → the repo the user expects. Treat missing provenance as *unknown*, not *bad*.
4. Baseline the maintainers, `_npmUser`, trusted publisher and attested repo. Alert when any of them changes, as with `mcp-remote` [V].
5. Check OSV (bulk data when offline) and name distance. Optionally add a cooldown with npm `min-release-age` ([definitions](https://github.com/npm/cli/blob/latest/workspaces/config/lib/definitions/definitions.js)) [V] or uv `exclude-newer = "7 days"` ([uv](https://docs.astral.sh/uv/reference/settings/)) [V].
6. Warn that a top-level pin leaves transitive dependencies floating; a container digest freezes them ([MCP guide](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/local-server-security)) [V].

**(b) Remote MCP URL**
1. Trust a registry match only when a DNS- or HTTP-authenticated namespace domain equals the URL's registrable domain. The registry doesn't check URL ownership [V].
2. Servers that use MCP authorization MUST serve RFC 9728 metadata ([spec](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery)) [V]. Compare the `resource` and `authorization_servers` domains with the claimed vendor [U].
3. Read any Server Card (SEP-2127, Final). Cards exclude tools ([SEP](https://modelcontextprotocol.io/seps/2127-mcp-server-cards)) [V] and have no signature field [U].
4. Hash a canonical `serverInfo` plus `tools/list` per auth context, since tools "MAY vary by the authorization" ([tools spec](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)) [V]. Re-check every session.

**(c) Claude Code plugin**
1. Read `~/.claude/plugins/known_marketplaces.json` and `installed_plugins.json` ([loading](https://code.claude.com/docs/en/plugins/loading.md)) [V]. Local records also hold `gitCommitSha` (observed) [V].
2. Classify the tier; Claude Code enforces official names. Record each entry's `sha`, `archive.sha256` or unpinned `ref` ([reference](https://code.claude.com/docs/en/plugins/marketplace-reference.md)) [V].
3. Dirhash `cache/<marketplace>/<plugin>/<version>/` and inventory the executable parts: hooks, `.mcp.json`, `bin/`, monitors and mods ([security](https://code.claude.com/docs/en/plugins/security.md)) [V].
4. Diff the executable parts after every update. Users can't SHA-pin reserved-name marketplaces, so the official catalog moves whenever Anthropic changes it [V].

**(d) Skill folder copied from GitHub**
1. Record the repo, the commit and a dirhash. Reuse `skills-lock.json` v2 `computedHash` ([skills CLI](https://github.com/vercel-labs/skills)) or ToolHive's `ContentDigest` ([lockfile.go](https://github.com/stacklok/toolhive/blob/main/pkg/skills/lockfile/lockfile.go)) [V].
2. Confirm the commit exists in the claimed repo and the owner is the expected org. Don't rely on the verified badge [V].
3. Inventory every file, including hidden files, `.pyc`, archives and fetched URLs. Scanners that read only what `SKILL.md` references were bypassed ([Trail of Bits](https://blog.trailofbits.com/2026/06/03/the-sorry-state-of-skill-distribution/)) [V].
4. Re-hash at session start and treat any drift as a new install.

**(e) Docker image**
1. Require `image@sha256:…`.
2. For `mcp/*` images, verify the cosign signature against Docker's key, as the gateway does by default ([gateway.go](https://github.com/docker/mcp-gateway/blob/main/cmd/docker-mcp/commands/gateway.go)) [V]. Report other images as unsigned unless they carry a keyless signature.
3. Compare the provenance attestation's revision with the catalog's `source.commit`.
4. Diff live `tools/list` against the catalog's declared `tools` (40 for `github-official`) [V].

## 4. Updates and change detection

| Type | Default update behaviour | Pinning available |
|---|---|---|
| `npx -y pkg` | Latest on each launch; without a TTY, `--yes` is assumed ([npm-exec](https://docs.npmjs.com/cli/v11/commands/npm-exec)) [V] | `pkg@x.y.z`. npm 12 blocks dependency lifecycle scripts by default, and `allow-scripts` covers npx ([CHANGELOG](https://github.com/npm/cli/blob/latest/CHANGELOG.md)) [V]. The server's own code still runs |
| `uvx pkg` | Latest "on the first invocation", then cached until `@latest`, a refresh or a prune ([uv](https://docs.astral.sh/uv/concepts/tools/)) [V] | `pkg==x.y.z`, `exclude-newer` [V] |
| Claude Code plugins | On by default for official and claude.ai marketplaces, off for third parties. Runs at a random delay of up to 10 min after the first message. `DISABLE_AUTOUPDATER` and related variables turn it off ([loading](https://code.claude.com/docs/en/plugins/loading.md)) [V] | `sha`, `sha256`. A manifest `version` holds the cached copy [V] |
| Directory plugins | Every commit to the tracked branch is scanned, then served ([publish](https://claude.com/docs/directory/publish)) [V] | None for users [U] |
| Skills | Hand copies never update. `npx skills update` advances `commit`; ClawHub writes `.clawhub/lock.json` [V] | Lock hashes and commits [V] |
| Docker MCP Toolkit | Moves with catalog digests [U] | Digest [V] |
| Remote servers | Tools "MAY change over time"; change notifications need a `subscriptions/listen` stream ([spec](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)) [V] | None in the protocol. The MCP guide says "Prefer clients that pin tool definitions" [V] |

**A real rug pull.** Paperclip-branded skills appeared on skills.sh on 5 Jul 2026 as "benign copies". They were weaponized on 11 Jul and gathered 1.7M aggregate installs before removal on 2 Aug ([Zenity write-up](https://raw.githubusercontent.com/mbrg/mbgsec/main/_posts/2026-08-06-attackers-target-agents-via-the-skill-supply-chain.md)) [V]. Anthropic warns that even Verified connectors' tools "can change after review" ([verification](https://claude.com/docs/connectors/verification)) [V].

| Existing tool | What it pins | Status |
|---|---|---|
| Snyk Agent Scan (formerly `mcp-scan`) | In mid-2025 it "detects changes to MCP tools via hashing" ([old README](https://github.com/snyk/agent-scan/blob/1e9c1005f584714b3c6d88dc87be2fa273ab3244/README.md)). Now `--storage-file` is a "No-op". Tool descriptions go to Snyk's API and require a `SNYK_TOKEN` ([CLI ref](https://github.com/snyk/agent-scan/blob/main/docs/cli-reference.md), [README](https://github.com/snyk/agent-scan)) | [V] |
| Trail of Bits `mcp-context-protector` | Trust-on-first-use pins of instructions, tool descriptions and schemas, with a semantic diff re-checked on `list_changed`. It identifies a server by its launch command, so code changes behind an unchanged `npx` command are missed ([README](https://github.com/trailofbits/mcp-context-protector)) | Archived [V] |
| Stacklok ToolHive | `toolhive.lock.yaml` records source, resolved reference, digest, content digest and a TOFU signer. `--image-verification` defaults to `warn` ([lockfile.go](https://github.com/stacklok/toolhive/blob/main/pkg/skills/lockfile/lockfile.go), [thv run](https://github.com/stacklok/toolhive/blob/main/docs/cli/thv_run.md)) | [V] |
| Docker MCP gateway | Digest-pinned catalog, with cosign verification for `mcp/*` images | [V] |
| Cisco MCP Scanner | No baseline or diff feature in its [README](https://github.com/cisco-ai-defense/mcp-scanner) | [V] |
| Cisco `skill-scanner` (separate tool) | Pins nothing. Trail of Bits bypassed it with a prompt-injection skill and binary or bytecode tricks. Their hardening PR (strict structure mode, JS/TS rules) was merged on 17 Feb 2026 but "no effect on the prompt injection approach". They also note that Anthropic's own Office skills ship `soffice.py`, which uses `LD_PRELOAD` and compiles C from a docstring, so it looks malicious to a scanner ([Trail of Bits](https://blog.trailofbits.com/2026/06/03/the-sorry-state-of-skill-distribution/), [PR #25](https://github.com/cisco-ai-defense/skill-scanner/pull/25)) | Active [V] |
| Claude Code | Caches a remote plugin blocklist at `~/.claude/plugins/blocklist.json` (`plugin`, `reason`, `text`). Undocumented; only test entries seen | [V] local |

**Implications for AI Guardian [U].** Keep a local lockfile entry for each extension with:
- source and resolved version or commit
- artifact digest and content dirhash
- attested repo and workflow
- maintainers
- canonical hashes of `serverInfo` and `tools/list` per auth context

Re-verify at launch, after updates and on `list_changed`. Rank changes in this order: ownership or provenance changes, then new executable parts, then description drift. Bundle OSV data and known-good names for offline use. Report results as "identity and integrity", never "safe".
