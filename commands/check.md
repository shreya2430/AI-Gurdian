---
description: Check AI Guardian's setup and which database tools it guards
argument-hint: "[--project DIR]"
allowed-tools: Bash(guardian *)
---

Run this with the Bash tool:

```
guardian check $ARGUMENTS
```

The first run can take up to a minute while AI Guardian finishes installing itself. That's normal.

If `guardian` isn't found, run `~/.ai-guardian/bin/guardian check $ARGUMENTS` instead. If that isn't there either, tell the user AI Guardian hasn't finished setting up: restart Claude Code, wait a minute, and run /ai-guardian:check again.

Then tell the user, in a few plain sentences:

- whether AI Guardian is installed and working;
- which database MCP servers and tools it found, and whether each one is guarded;
- anything they should fix, with the exact command that fixes it.

Don't change any settings yourself.
