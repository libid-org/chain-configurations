#!/usr/bin/env bash
# Refuses a run of apply.yml that would send transactions from anywhere but
# main, or with anything but a release: MODE, SOURCE and CONTRACTS_REF are the
# run's inputs, GITHUB_REF its ref. `mode: plan` sends nothing and passes.
# In both modes it refuses a REPOINT that is no list of targets, or that comes
# with what an apply alone does: WITH_APPLY says whether the run asks for it.
set -euo pipefail
refuse() {
  echo "::error::$1"
  exit 1
}
if [ -n "$REPOINT" ]; then
  [[ "$REPOINT" =~ ^[a-z-]+=0x[0-9a-fA-F]{40}(,[a-z-]+=0x[0-9a-fA-F]{40})*$ ]] ||
    refuse "repoint must be a comma list of <component>=<address>, with no space"
  [ "$WITH_APPLY" = false ] ||
    refuse "repoint takes no upgrade, confirm_fresh_deploy or fund: it runs instead of an apply"
fi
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
