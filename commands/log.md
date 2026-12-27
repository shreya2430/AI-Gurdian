---
description: Show what AI Guardian recently allowed, asked about or blocked
argument-hint: "[--limit N]"
allowed-tools: Bash(guardian *)
---

Run this with the Bash tool:

```
guardian log $ARGUMENTS
```

Then sum it up for the user in plain words: how many database calls AI Guardian saw, which ones it asked about or blocked, and on which databases. The log never holds SQL text, only a fingerprint and the kinds of statement, so don't guess at the SQL.
