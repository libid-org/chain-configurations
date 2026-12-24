#!/usr/bin/env bash
# Checks `redact` from .github/redact.sh against a stub RPC_URL: every
# spelling of each URL part becomes `<RPC_URL>`, other bytes, line ends and
# the last line pass unchanged, and a pipeline keeps its command's exit
# status. Prints one line per check and exits 1 when any check fails.
set -uo pipefail
export LC_ALL=C
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
export RPC_URL=' https://us%65r:Sup3rSecretPass@eth-mainnet.example.com:443/v2/AbCd%2DEfGh12345?apikey=QueryKey9999&x=1 '
# shellcheck source=.github/redact.sh
source "$here/redact.sh"
parts=(Sup3rSecretPass 'AbCd%2DEfGh12345' 'AbCd-EfGh12345' QueryKey9999 'us%65r:Sup3rSecretPass' 'user:Sup3rSecretPass')
failed=0
check() { # check <name> <expected> <actual>
  if [ "$2" = "$3" ]; then echo "ok   $1: $3"; else echo "FAIL $1: expected $2, got $3"; failed=1; fi
}
input() {
  printf 'whole: %s\n' "$RPC_URL"
  printf 'trimmed: https://us%%65r:Sup3rSecretPass@eth-mainnet.example.com:443/v2/AbCd%%2DEfGh12345?apikey=QueryKey9999&x=1\n'
  printf 'other host: https://ETH-MAINNET.EXAMPLE.COM/v2/AbCd%%2DEfGh12345\n'
  printf 'decoded path: AbCd-EfGh12345 crlf\r\n'
  printf 'bytes \xff\xfe query QueryKey9999 \x00 end\n'
  printf 'userinfo user:Sup3rSecretPass password alone Sup3rSecretPass\n'
  printf 'last line no newline QueryKey9999'
}

input | redact > "$work/out"
check "redact exit" 0 "$?"
for part in "${parts[@]}"; do
  check "lines still holding $part" 0 "$(grep -acF -- "$part" "$work/out")"
done
check "lines with <RPC_URL>" 7 "$(grep -ac '<RPC_URL>' "$work/out")"
check "CRLF lines" 1 "$(grep -ac $'\r$' "$work/out")"
check "lines with bytes ff fe" 1 "$(grep -ac $'\xff\xfe' "$work/out")"
check "NUL bytes" 1 "$(tr -cd '\000' < "$work/out" | wc -c | tr -d ' ')"
check "newlines in and out" "$(input | wc -l | tr -d ' ')" "$(wc -l < "$work/out" | tr -d ' ')"
check "last line, with no newline" "last line no newline <RPC_URL>" "$(tail -n 1 "$work/out")"

# A key in the host name, as a client prints the host alone. A name that is no key stays.
host_key() { # host_key <host as the client prints it>
  RPC_URL='https://AbCdEf0123456789xyz.ethereum-sepolia-rpc.example.com:443/v2' redact <<< "dns error, host $1"
}
check "key in the host" "dns error, host <RPC_URL>.ethereum-sepolia-rpc.example.com" \
  "$(host_key AbCdEf0123456789xyz.ethereum-sepolia-rpc.example.com)"
check "key in the host, in small letters" "dns error, host <RPC_URL>.ethereum-sepolia-rpc.example.com" \
  "$(host_key abcdef0123456789xyz.ethereum-sepolia-rpc.example.com)"

( set -euo pipefail; { echo "err $RPC_URL"; exit 1; } | redact > /dev/null )
check "pipeline exit when the command fails" 1 "$?"

# The balance step's shape: stdout captured, stderr through redact, the command's exit kept.
cast() { echo 123; echo "error at $RPC_URL" >&2; return "${CAST_RC:-0}"; }
( set -euo pipefail; bal=$({ cast 2>&1 1>&3 | redact >&2; } 3>&1); echo "$bal" ) > "$work/bal-out" 2> "$work/bal-err"
check "balance exit" 0 "$?"
check "balance stdout" 123 "$(cat "$work/bal-out")"
check "balance stderr" "error at <RPC_URL>" "$(cat "$work/bal-err")"
( set -euo pipefail; CAST_RC=1; bal=$({ cast 2>&1 1>&3 | redact >&2; } 3>&1); echo "$bal" ) > /dev/null 2>&1
check "balance exit when cast fails" 1 "$?"

exit "$failed"
