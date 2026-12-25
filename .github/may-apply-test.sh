#!/usr/bin/env bash
# Checks .github/may-apply.sh: what it lets pass, and the reason it names for
# each run it refuses. Prints one line per check and exits 1 when any fails.
set -uo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
main=refs/heads/main
commit=0123456789abcdef0123456789abcdef01234567
failed=0
check() { # check <name> <text of the refusal, empty where it passes> <mode> <ref> <source> <contracts_ref>
  local said status=0 as_expected=1
  said=$(MODE=$3 GITHUB_REF=$4 SOURCE=$5 CONTRACTS_REF=$6 bash "$here/may-apply.sh" 2>&1) || status=$?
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
exit "$failed"
