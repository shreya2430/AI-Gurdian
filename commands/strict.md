---
description: Turn AI Guardian's strict mode on or off, or show it
argument-hint: "[on|off|status]"
allowed-tools: Bash(guardian *)
disable-model-invocation: true
---

Run this with the Bash tool:

```
guardian strict $ARGUMENTS
```

Turning strict mode on or off changes AI Guardian's settings, so Claude Code will ask the user to approve it. That's expected.

Then tell the user in a sentence or two what strict mode now does: when it's on, destructive SQL on databases not marked as development is blocked outright and the agent is told to ask the user instead; when it's off, AI Guardian asks the user first.
