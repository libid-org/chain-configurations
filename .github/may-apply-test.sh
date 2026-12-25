#!/usr/bin/env bash
# Checks .github/may-apply.sh: what it lets pass, and the reason it names for
# each run it refuses. Prints one line per check and exits 1 when any fails.
set -uo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
main=refs/heads/main
commit=0123456789abcdef0123456789abcdef01234567
targets=notary-service=0x$commit,handle-escrow=0x$commit
failed=0
check() { # check <name> <text of the refusal, empty where it passes> <mode> <ref> <source> <contracts_ref> [<repoint> <with an apply>]
  local said status=0 as_expected=1
  said=$(MODE=$3 GITHUB_REF=$4 SOURCE=$5 CONTRACTS_REF=$6 REPOINT=${7:-} WITH_APPLY=${8:-false} bash "$here/may-apply.sh" 2>&1) || status=$?
  if [ -z "$2" ]; then
    [ "$status" -eq 0 ] && [ -z "$said" ] || as_expected=0
  else
    [ "$status" -eq 1 ] && [[ "$said" == "::error::"*"$2"* ]] || as_expected=0
  fi
  if [ "$as_expected" = 1 ]; then echo "ok   $1"; else echo "FAIL $1: exit $status, said: $said"; failed=1; fi
}
check "apply a release from main" "" apply "$main" release ""
check "plan a release from a branch" "" plan refs/heads/side release ""
check "plan a branch build" "" plan refs/heads/side branch ""
check "plan a contracts commit" "" plan refs/heads/side branch "$commit"
check "apply from a branch" "only from main" apply refs/heads/side release ""
check "apply from a tag" "only from main" apply refs/tags/v1.2.3 release ""
check "apply a branch build of main" "not source: branch" apply "$main" branch ""
check "apply a contracts commit" "not source: branch" apply "$main" branch "$commit"
check "apply a release with a contracts commit" "not a contracts_ref" apply "$main" release "$commit"
check "apply an unnamed source" "not source: ;" apply "$main" "" ""
check "an unknown mode" "plan or apply" Apply "$main" release ""
check "repoint from main" "" apply "$main" release "" "$targets" false
check "plan a repoint from a branch" "" plan refs/heads/side release "" "$targets" false
check "repoint from a branch" "only from main" apply refs/heads/side release "" "$targets" false
check "repoint with an upgrade" "instead of an apply" apply "$main" release "" "$targets" true
check "plan a repoint with an upgrade" "instead of an apply" plan refs/heads/side release "" "$targets" true
check "repoint to a short address" "a comma list" plan refs/heads/side release "" "handle-escrow=0x12" false
check "repoint with a space" "a comma list" plan refs/heads/side release "" "${targets/,/, }" false
check "repoint with more behind it" "a comma list" plan refs/heads/side release "" "$targets --yes" false
exit "$failed"
