#!/usr/bin/env bash
# Refuses a run of apply.yml that would send transactions from anywhere but
# main, or with anything but a release: MODE, SOURCE and CONTRACTS_REF are the
# run's inputs, GITHUB_REF its ref. `mode: plan` sends nothing and passes.
set -euo pipefail
refuse() {
  echo "::error::$1"
  exit 1
}
case "$MODE" in
  plan) exit 0 ;;
  apply) ;;
  *) refuse "mode is plan or apply, not '$MODE'" ;;
esac
[ "$GITHUB_REF" = refs/heads/main ] ||
  refuse "mode: apply runs only from main, not $GITHUB_REF; dispatch mode: plan from a branch"
[ "$SOURCE" = release ] ||
  refuse "mode: apply runs only a release, on every network, not source: $SOURCE; try a branch on a local node (README.md)"
[ -z "$CONTRACTS_REF" ] ||
  refuse "mode: apply runs only a release, on every network, not a contracts_ref; try one on a local node (README.md)"
