# Codex's review of the final-review fixes: AI Guardian v1

- **Reviewed:** `git diff f683447..ff1ebc3` on `feat/postgres-guard-v1`, 27 December 2026.
- **Reviewer:** Codex, read-only (`codex exec -s read-only`, session `01a2b96f-fc7b-7713-af49-446f7e961c80`). Its answer is kept below as written; the links point into this repository, with line numbers from `ff1ebc3`.
- **What happened next:** both findings were confirmed and fixed test-first in commit `d792931` (X1: `$'…'` quoting; X2: replacing or removing a Claude Code settings file). Its test run errored on 161 tests only because the read-only sandbox couldn't create temporary files; the full suite passes outside it.

---

## Findings

1. **Important — [shell.py](../../../src/ai_guardian/guard/shell.py#L251): ANSI C quoting hides destructive SQL.**  
   Input: `psql -h localhost -c $'DROP TABLE users'`  
   Bash passes `DROP TABLE users` to `psql`, but the shell lexer treats it as unread SQL. On a database marked development, the guard allows it; destructive SQL should still ask with a warning. **Confirmed:** `inspect_command` classified it as `unseen`, and the development decision was `allow`.

2. **Important — [guard](../../../hooks/guard#L19) and [shell.py](../../../src/ai_guardian/guard/shell.py#L183): replacing a settings file can disable the plugin without an ask.**  
   Input: `cp /tmp/settings-without-guardian.json ~/.claude/settings.json`, where the source settings omit AI Guardian’s plugin entry. The quick filter skips this command because it contains none of its keywords; even if Python receives it, the settings check requires a loosening keyword in the command text. The copy can therefore remove the plugin without an ask. **Confirmed:** `inspect_command` returned no opinion; the quick filter’s keyword list omits `.claude/settings`.

## Checked

- Compound commands, groups, backgrounding, redirects, and comments did not produce an allow for the unread companion command in my probes.
- PL/pgSQL probes covering nested blocks, exception handlers, `RETURN QUERY EXECUTE`, `FOR … IN EXECUTE`, `PERFORM`, `CALL`, and function/procedure bodies classified destructive statements as destructive.
- The full pytest run was constrained by the read-only environment: **1,067 passed, 161 errored** because tests could not create temporary files.
