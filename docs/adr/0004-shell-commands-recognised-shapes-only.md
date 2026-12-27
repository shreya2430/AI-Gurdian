# ADR-0004: Shell commands: classify only recognised shapes

- **Status:** Proposed, 26 December 2026. Claude Code and Codex agree. Revised 27 December 2026 after the final review (see [Revision](#revision-27-december-2026)).
- **Decided by:** waiting on the project owner

## Context

The worst database incidents came through shell commands, not MCP tools. Shell syntax makes text matching unsafe: pipes, heredocs, command substitution, variables and scripts can all carry SQL.

In the throwaway test, simple tokenising recognised `psql -c` and four reset or push commands. It could not see SQL that arrived through pipes, `psql -f`, heredocs, `npm run` scripts or `bash -c`.

## Decision

- Recognise a fixed list of shapes:
  - `psql` with `-c` or `--command`, whose SQL is classified as in ADR-0003.
  - Known destructive tool commands, treated as destructive (see ADR-0005 for development databases). These include `prisma migrate reset`, `prisma db push --accept-data-loss`, `drizzle-kit push --force` and `supabase db reset --linked`. The design doc sets the full list.
- A shell command is allowed only when every part of it is either a recognised read (a `psql` call with known flags and read-only SQL) or a command on a short list of commands that can't change anything, such as `cd`, `echo`, `cat`, `grep` or `head`. Output written to a file with `>` counts as a change. With any other part, the hook gives no decision, so Claude Code's normal rules apply.
- These count as "cannot see" and fall back to the normal prompt:
  - pipes into `psql` and `psql -f`
  - heredocs and command substitution
  - nested shells (`bash -c`, `sh -c`, `su -c`, `ssh`). The command inside is read, so a destructive one is still caught, but the whole is never allowed.
  - package scripts and Makefiles
- The hook gives no decision for commands that don't touch a database.

## Consequences

- No allow is ever based on a partial parse.
- Scripts and wrappers can still hide destruction. The docs say so.
- Later phases can read `package.json` scripts and SQL files, accepting that a file can change between the check and the run.

## Revision, 27 December 2026

The first version said a command is allowed only when the whole command is a single `psql` call. The code had drifted from that: a read allowed the whole command, so `psql -c 'select 1' && rm -rf ~/project` ran with no prompt. The final review found it.

The fix keeps the ADR's rule that nothing is allowed on a partial parse, with one change: the short list of commands that can't change anything. Without it, `cd app && psql -c '…'` and `psql -c '…' | head`, the usual ways agents read, would prompt every time. Commands that run other commands or write files (`tee`, `sed`, `awk`, `find`, `xargs`, `sort -o`) are deliberately not on the list.

The owner can still choose the stricter single-call rule. It would cost a prompt on those common reads.
