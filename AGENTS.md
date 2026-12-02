# AGENTS.md

## Layout

- The Go source is in `src/`; `go.mod`, `Makefile`, `VERSION` and the docs stay at the root. Build with `make build`, test with `go test ./...` from the root.

## Git

- Work on `main`. No feature branches.
- Commit under your own name and address.
- Push to `origin/main` right after every commit, so reviewers see what a RESULT names.
- Housekeeping: delete merged branches and unused worktrees, and empty the scratch you made in `temp/` and similar folders. Leave files others put there.
- `temp/` is for screenshots and evidence and is never committed.
