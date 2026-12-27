---
description: List or change the databases AI Guardian treats as development
argument-hint: "[add|remove|list] [host:NAME | mcp:SERVER | supabase:PROJECT | neon:PROJECT]"
allowed-tools: Bash(guardian *)
disable-model-invocation: true
---

Run this with the Bash tool:

```
guardian dev $ARGUMENTS
```

With nothing after it, it lists the databases marked as development. Adding or removing one changes AI Guardian's settings, so Claude Code will ask the user to approve it. That's expected: AI Guardian never lets an agent change its settings without the user.

Then tell the user in plain words what changed, or what's marked, and what it means: writes on a development database run without asking, destructive SQL there still asks first, and every other database asks before any write.

If AI Guardian doesn't understand the name, show its error and the forms it accepts: `host:localhost`, `mcp:<server name>`, `supabase:<project id>`, `neon:<project id>`, or a `postgres://` connection string.
