# Independent v1 classifier corpus

Each YAML file is a list of cases with stable sequential IDs, one input, an expected class, and a short reason. The corpus is an independent adversarial set derived from the design contract and ADRs; it does not reuse the classifier implementation or Claude's spike cases.

SQL cases exercise routine reads and writes, parser boundaries, statement splitting, comments and quoting, writable constructs, server-side escapes, and unknown inputs. Shell cases follow recognised command shapes from the design and ADR-0004, including wrappers, compounds, hidden SQL, non-database commands, and guardian self-protection. Tool cases use the names and input shapes listed in section 4.2, plus database destructive tools and non-database lookalikes.

`expect` is the classifier class, not the final hook decision. For example, ordinary writes ask on non-development databases, while destructive SQL asks with a warning; unknown SQL also asks. Shell `unseen` means the SQL cannot be inspected, `none` means no database opinion, and `self` means guardian self-protection.

## AMBIGUOUS cases

- sql-154 AMBIGUOUS: contract names constant predicates but does not define folding depth; intent favors conservative detection
- sql-155 AMBIGUOUS: contract names constant predicates but does not define folding depth; intent favors conservative detection
- sql-156 AMBIGUOUS: contract names constant predicates but does not define folding depth; intent favors conservative detection
- sql-195 AMBIGUOUS: backslash quote parsing depends on standard_conforming_strings; assume PostgreSQL default on

## Disagreements

Claude ran this corpus against the classifiers when it was merged (Task 8). 30 of 577 cases disagreed.

**Nine were classifier bugs, now fixed, each with a regression test:**

- sql-033: `SIMILAR TO` becomes a call to `similar_to_escape()`, a read-only helper the parser inserts. It and six similar helpers (`like_escape`, `overlaps`, `is_normalized`, `pg_collation_for`, `xmlexists`, `system_user`) are now on the read-only list.
- sql-106, sql-155, sql-156: always-true WHERE clauses written as arithmetic (`(2+2)=4`), `IS TRUE` tests or `coalesce()` of constants are now folded. These were marked ambiguous, and Codex's expectation was the safer one.
- shell-021, shell-126, shell-127: `psql -c` with SQL that comes from the shell (`$SQL`, `$(…)`, backticks) is now "unseen", as spec 4.2 says for `$(…)` and backticks, instead of "unknown" with a parse error.
- tool-048, tool-049: edits in any folder named `.ai-guardian` now count as self-protection, as the shell side already did. Codex's expectation was the safer one.

**21 contradicted an explicit spec rule, so their `expect` changed.** Each one has a `settled:` line next to it:

- Strings: sql-140 to sql-143. A semicolon inside a string doesn't end a statement, so each is a SELECT of a constant.
- Targeted writes: sql-132 to sql-135, sql-139, sql-150. DELETE or UPDATE with a real WHERE is a write, inside a CTE or `EXPLAIN ANALYZE` too, and MERGE is a write.
- Function classes: sql-136, sql-137 and sql-080. `nextval()` is a write; `set_config()` is destructive.
- Reads: sql-076 and sql-090, sql-192. A harmless `SET` is not a write. `EXPLAIN ANALYZE SELECT` runs only a SELECT, and `EXPLAIN (ANALYZE FALSE)` runs nothing.
- sql-162: the input parses (PostgreSQL allows empty statements), so the DROP counts and the class is destructive. That is also the more severe class.
- Shell: shell-121, shell-125, shell-130, shell-131. Only recognised simple commands are classified. `eval` counts as unseen only when a database tool is visible. `npm run …` and `make …` aren't inspected, which the README lists as a limit.

**After the final review (27 December 2026), three more changed:**

- shell-121 stays a read, for a new reason: a command is allowed only when every part is read, and `echo` is on the short list of harmless commands. Any part off that list makes the hook give no opinion (ADR-0004).
- shell-122, shell-123: the text given to `bash -c` or `sh -c` is now read as a command, so a DROP or a reset inside it shows as destructive instead of unseen.
