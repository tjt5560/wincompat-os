# Git hooks
<!-- SPDX-License-Identifier: MPL-2.0 -->

- `pre-commit`: runs `python3 testing/privacy/privacy_lint.py` (privacy patterns plus the secret
  scan) and stops the commit unless it prints `privacy-lint: OK`. Then runs the advisory
  contradicting-docs check (`testing/docs/check_docs_consistency.py`) if present, which never blocks.
- `pre-merge-commit`: runs the same check as `pre-commit` before a merge commit is created (for
  example `git merge --no-ff`), so a merge that brings in a privacy violation is stopped too.
  A fast-forward merge creates no commit and runs no hook.
- `commit-msg`: the commit guard (`commit_guard.py`). Warns, never blocks, when the staged change
  touches code without a changed test file and without a `No-Test: <reason>` trailer. It reuses the
  existing change gate, `testing/ci/check_change_ships_test.py`.

Not gated: rebase and cherry-pick. Git has no pre-commit-style hook for the commits they replay,
and the team does not use them on main (coordinator decision, 2026-12-16). The privacy lint and
gitleaks run before every public push, which catches anything that slips through.

The privacy lint finds the repo root from its own location, so the hooks also work in linked
worktrees (`git worktree add`), including paths with spaces.

Install once per clone (`core.hooksPath` is local config, so fresh or separate clones need it):

    make install-hooks

which runs `git config core.hooksPath testing/hooks`. Never bypass the hooks with
`git commit --no-verify` (or `-n`) (CONTRIBUTING section 8).

The hooks must stay executable (`git update-index --chmod=+x` keeps that in git).
Tests: `python3 -m unittest discover -s testing/hooks -p 'test_*.py'` (also run by `make test-ci`).
