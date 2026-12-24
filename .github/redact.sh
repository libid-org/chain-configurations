# shellcheck shell=bash
# `redact`: copies standard input to standard output line by line, as bytes,
# with `<RPC_URL>` in place of the `RPC_URL` value, its trimmed form, its
# `user:password`, and each path segment, query value, user name and
# password of 8 or more characters, each as written and percent-decoded, and
# each part of the host name of 16 or more characters with a digit among them,
# as written and in small letters.
# Those parts hold a provider's key, and they stay the same whatever
# spelling of the host or port a client prints, or when an endpoint's
# message names the key alone. Without `RPC_URL` the input passes unchanged.
redact() {
  python3 -u -c '
import os, re, sys, urllib.parse

url = os.environ.get("RPC_URL", "")
parts = urllib.parse.urlsplit(url.strip())
values = [pair.partition("=")[2] or pair for pair in parts.query.split("&")]
userinfo = parts.netloc.rpartition("@")[0] if parts.password is not None else ""
whole = [url, url.strip(), userinfo]
keys = parts.path.split("/") + values + [parts.username or "", parts.password or ""]
host = re.split("[.:]", parts.netloc.rpartition("@")[2])
host = [part for part in host if len(part) >= 16 and re.search("[0-9]", part)]
spelled = lambda names: names + [urllib.parse.unquote(name) for name in names]
names = spelled(whole) + [name for name in spelled(keys) if len(name) >= 8]
names += host + [part.lower() for part in host]
names = sorted({name for name in names if name}, key=len, reverse=True)
names = [name.encode() for name in names]
for line in sys.stdin.buffer:
    for name in names:
        line = line.replace(name, b"<RPC_URL>")
    sys.stdout.buffer.write(line)
'
}
