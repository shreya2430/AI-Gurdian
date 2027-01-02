---
description: Open AI Guardian's page in your browser (check and install tools, see what you have, undo, activity)
argument-hint: "[--port PORT]"
allowed-tools: Bash(guardian *), Bash(~/.ai-guardian/bin/guardian *)
---

The page keeps running until it is stopped, so start it with the Bash tool **in the background** (run_in_background), never in the foreground:

```
guardian ui $ARGUMENTS
```

If `guardian` isn't found, run `~/.ai-guardian/bin/guardian ui $ARGUMENTS` in the background instead. If that isn't there either, tell the user AI Guardian hasn't finished setting up: restart Claude Code, wait a minute, and try /ai-guardian:ui again.

It opens the browser by itself. Read the first lines it prints and give the user the link (it starts with http://127.0.0.1 and carries a key), in case the browser didn't open.

Then tell the user, in two short sentences: the page only works on this computer, and it stays open until this Claude Code session ends or they ask you to stop it.
