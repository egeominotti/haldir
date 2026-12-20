# CLAUDE.md

`AGENTS.md` is the **single source of truth** for all engineering rules, hard prohibitions, crate DAG ownership, formal-first workflows, and repository conventions in Haldir.

Before editing code or running reviews:

1. Read `AGENTS.md`.
2. Load the matching project-local skill from `.agents/skills/`:
   - `.agents/skills/haldir-formal-change/SKILL.md`
   - `.agents/skills/haldir-zero-mock-testing/SKILL.md`
   - `.agents/skills/haldir-security-audit/SKILL.md`
3. Run `./scripts/check-agent-invariants.sh` for fast guardrail checks and `./scripts/verify-all.sh` before finishing.
