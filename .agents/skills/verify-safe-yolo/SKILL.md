---
name: verify-safe-yolo
description: Verify changes to safe-yolo (Python 3.12 CI parity unit tests, packaged installation check, and local eng scan) before opening or approving a PR.
---

# Verify `safe-yolo`

Run these checks locally before opening a PR or claiming a change is ready for merge.

## 1. CI parity checks (Python 3.12, `.github/workflows/tests.yml`)

```bash
python3 -m unittest discover -s tests/unit
python3 scripts/publish.py --check
```

- `unittest` must pass with 0 failures and 0 errors.
- `scripts/publish.py --check` must pass cleanly on a clean committed tree (verifies packaging and installation integrity).

## 2. Local engineering-standard audit

```bash
eng scan
```

- `eng scan` (machine tool, not run in CI) must report `questions: 0 (0 undecided, 0 migrate, 0 drift)`.

## 3. Guardrails

- Keep runtime zero-dependency Python 3.12+ stdlib (no `pyproject.toml`, `requirements.txt`, or third-party runtime packages).
- Never weaken consequence-policy deny rules or hook-integrity verification without explicit owner direction.
- Never publish or mutate GitHub Releases outside `.github/workflows/publish.yml` (`workflow_dispatch` on `main`).
