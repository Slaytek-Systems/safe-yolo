# Agent instructions (`safe-yolo`)

Small, zero-dependency Python 3 deterministic guard for high-agency coding agents.
Everything is allowed except an explicit deny set (permanent deletion, raw Git history/ref destruction, direct prod/infra bypasses, privileged remote execution, public exposure, credential access, whole-root recursive search, and hook tampering).

## Layout

| Path | Owns |
|---|---|
| `engine/` | Consequence-policy kernel, shell/SSH command parsing, quarantine |
| `adapters/` | Native harness hook adapters (Codex, Claude Code, Cursor, OpenCode, Antigravity, Devin, Grok) |
| `scripts/` | Packaging, install, update, doctor, and release publishing (`publish.py`) |
| `policy/`, `contracts/` | Explicit policy rules and hook/architecture contracts |
| `tests/unit/`, `tests/corpus/` | Unit tests and command evaluation corpus |
| `VERSION`, `RELEASE.md`, `PUBLISHING.md` | Release version, notes, and publishing runbook |

## Commands

```bash
python3 -m unittest discover -s tests/unit   # unit test suite
python3 scripts/publish.py --check           # verify packaged installation
eng scan                                     # engineering-standard audit (machine eng)
```

## Rules

- Keep the runtime zero-dependency Python 3 stdlib (tested on Python 3.12 in CI). Do not add third-party package manifests or external runtime dependencies.
- Never weaken or bypass the deny set or hook-integrity checks.
- Every behavior change needs unit tests in `tests/unit/` and a passing `python3 scripts/publish.py --check`.
- Releases are cut only from `main` via `.github/workflows/publish.yml` (`workflow_dispatch`) after `VERSION` and `RELEASE.md` are updated (`PUBLISHING.md`).
- Run `.agents/skills/verify-safe-yolo/SKILL.md` before claiming a change is ready to merge.
