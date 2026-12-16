# Git hooks

- `pre-commit`: runs `python3 testing/privacy/privacy_lint.py` (privacy patterns plus the secret
  scan) and stops the commit unless it prints `privacy-lint: OK`. Then runs the advisory
  contradicting-docs check (`testing/docs/check_docs_consistency.py`) if present, which never blocks.
- `commit-msg`: the commit guard (`commit_guard.py`). Warns, never blocks, when the staged change
  touches code without a changed test file and without a `No-Test: <reason>` trailer. It reuses the
  existing change gate, `testing/ci/check_change_ships_test.py`.

Install once per clone (no Makefile change needed):

    git config core.hooksPath testing/hooks

The hooks must stay executable (`git update-index --chmod=+x` keeps that in git).
Status: new, for Testing to review. Not yet wired into CI.
