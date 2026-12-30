---
description: Explain what AI Guardian would do with some SQL or a shell command
argument-hint: "<SQL or command> [--target host:NAME]"
allowed-tools: Bash(guardian *)
---

The user wants to know what AI Guardian would do with this SQL or shell command:

$ARGUMENTS

Run `guardian explain` on it with the Bash tool. Pass the text unchanged on standard input with a quoted heredoc, so quotes, semicolons and `$` survive:

```
guardian explain - <<'AI_GUARDIAN_TEXT'
<the SQL or command, exactly as the user gave it>
AI_GUARDIAN_TEXT
```

If the user named a database with `--target`, put it before the `-`, for example `guardian explain --target host:localhost - <<'AI_GUARDIAN_TEXT'`, and leave it out of the text.

Then explain the result in plain words: what the SQL or command does, whether AI Guardian would let it run, ask first, or block it, and why. Never run the SQL or the command itself.
