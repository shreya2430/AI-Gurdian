# Checking and installing MCP servers, skills and plugins

AI Guardian can check something before you install it, install only the parts you need, and later tell you what you don't use. All of it works from the terminal and from the page that `guardian ui` opens.

## Check before you install

    guardian vet npx -y @modelcontextprotocol/server-postgres
    guardian vet mcp-server-fetch
    guardian vet https://github.com/owner/some-skills
    guardian vet ./downloaded-plugin
    guardian vet '{"mcpServers": {...}}'

You get one of three answers:

- **No problems found.** Nothing in the checks below looked wrong.
- **Review before installing.** Something is worth a look, such as a package published last week, a tool that sends data out, or a server that talks to the network when it starts.
- **Don't install.** Something clearly bad: a package listed as malicious, a name that copies an official one, tool descriptions that hide instructions for the AI, or a server that tried to send a decoy secret out during its trial run.

The command exits with 0, 1 or 3 for those three answers, so it can be used in scripts. `--json` prints the full report.

### What gets checked

| Check | npm / PyPI | Docker image | Remote URL | Skill, plugin, folder |
|---|---|---|---|---|
| Registry facts: publisher, age, downloads, deprecation | yes | | | |
| Known malware and vulnerabilities (OSV) | yes | | | |
| Look-alike and fake "official" names | yes | | | |
| Its files, read for patterns from real attacks | yes | | | yes |
| Trial run in a locked sandbox | yes | lists tools only | | |
| Tool descriptions, read for hidden instructions | yes | yes | | yes (skills) |
| Tools that change after start (rug pull) | yes | | | |

Every report says what was checked and what wasn't. A remote server is checked from its address only: AI Guardian doesn't connect to it.

### The trial run

When Docker is running, AI Guardian installs the package inside a throwaway container and starts it:

- Install scripts run with the network off. The server then starts with the network off and is asked for its tools twice, a few seconds apart.
- The container holds decoy secrets: SSH keys, cloud credentials, `.env` files, a browser profile and a wallet. Each holds a random marker, so if the marker shows up anywhere the server sends, AI Guardian knows it leaked.
- Every file opened, process started and connection tried is recorded. DNS and web requests go to fake servers inside the container, which note where the server tried to go.
- It runs as an ordinary user with a read-only root, no extra privileges, and limits on memory, CPU and processes.
- Any key the server asks for, such as `GITHUB_TOKEN`, gets a placeholder value. Your real keys never go in.

Without Docker the trial run is skipped, and the report says so. `--no-sandbox` skips it on purpose.

## Install only what you need

    guardian add npx -y @modelcontextprotocol/server-github

`guardian add` checks first, then shows the server's tools grouped by what they do: reads only, changes things, can delete or destroy, runs commands, sends data out. Keep everything, pick a preset (`read-only` or `no-delete`), or list the tools you want. The tools you leave out are switched off with deny rules in Claude Code's settings, so Claude can't call them. Switch them back on any time:

    guardian tools github                 # see what's on
    guardian tools github --only get_issue,list_issues

For a plugin or a folder of skills, `guardian add` lets you pick which skills to copy. Skills copied this way don't update with the plugin, so run `guardian add` again to get a newer version.

AI Guardian pins the version it checked, so the server you run is the one it looked at. It won't install a "Don't install" result unless you pass `--force`. Before it changes a Claude Code config file, it saves a copy in `~/.ai-guardian/config-backups`.

## Trim what you don't use

Once AI Guardian is installed it notes the name of each MCP tool and skill Claude uses, with the time. It records names only: never arguments, SQL or results. After a month:

    guardian tidy

lists servers, tools and skills you haven't used in 30 days (`--days` to change it), leaving out anything installed in that time, and offers to remove them. Removed skills go to `~/.ai-guardian/trash`, not the bin.

## The page

    guardian ui

opens a page on your own computer with five tabs: **Check & install**, **What you have**, **Undo**, **Try a command** and **Activity**. It does everything above with buttons. Paste what you want to install, watch the check run, untick the tools you don't need and press Install. The page only listens on 127.0.0.1 and needs the key in the link it prints.
