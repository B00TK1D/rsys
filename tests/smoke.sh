#!/bin/sh
# End-to-end smoke test for rsys/rsysd.
#
# Runs rsysd on localhost and executes a series of commands through `rsys`,
# comparing their output against native execution. Linux x86_64 only.
#
# Usage: tests/smoke.sh [port]
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

PORT=${1:-${RSYS_TEST_PORT:-15555}}
LOG=$(mktemp "${TMPDIR:-/tmp}/rsysd-smoke.XXXXXX")
FAILS=0

cleanup() {
  if [ -n "${SRV:-}" ]; then kill "$SRV" 2>/dev/null || true; fi
  pkill -x rsysd 2>/dev/null || true
  rm -f "$LOG"
  rm -rf /tmp/rsys-smoke-$$
}
trap cleanup EXIT INT TERM

make >/dev/null

./rsysd "$PORT" >"$LOG" 2>&1 &
SRV=$!
sleep 0.3

WORK=/tmp/rsys-smoke-$$
mkdir -p "$WORK"

# @W@ is replaced with a directory unique to each side, so commands that
# create files can be compared without the forwarded run seeing the native
# run's side effects (both run on the same machine).
check() {
  name=$1
  cmd=$2
  nat_dir="$WORK/native"
  fwd_dir="$WORK/forwarded"
  mkdir -p "$nat_dir" "$fwd_dir"
  ncmd=$(printf '%s' "$cmd" | sed "s|@W@|$nat_dir|g")
  fcmd=$(printf '%s' "$cmd" | sed "s|@W@|$fwd_dir|g")
  native=$(sh -c "$ncmd" 2>&1 || true)
  forwarded=$(./rsys 127.0.0.1 "$PORT" sh -c "$fcmd" 2>&1 || true)
  if [ "$native" = "$forwarded" ]; then
    echo "ok   - $name"
  else
    echo "FAIL - $name"
    echo "  native:    $native"
    echo "  forwarded: $forwarded"
    FAILS=$((FAILS + 1))
  fi
}

check "cat file"        "cat /etc/hostname"
check "list directory"   "ls -la /etc/hostname"
check "stat file"        "stat -c %s:%a /etc/passwd"
check "word count"       "wc -l /etc/passwd"
check "readlink"         "readlink /etc/alternatives/awk"
check "relative cwd"     "sh -c 'cd /etc && pwd -P && ls passwd'"
check "pipe"             "sh -c 'echo hello | tr a-z A-Z'"
check "shell redirection" "sh -c 'echo data > @W@/f; cat @W@/f'"
check "mkdir/symlink"    "sh -c 'mkdir -p @W@/d && ln -s target @W@/d/l && readlink @W@/d/l'"
check "hard link"        "sh -c 'echo x > @W@/d/f && ln @W@/d/f @W@/d/h && stat -c %h @W@/d/h'"
check "chmod"            "sh -c 'echo x > @W@/d/m && chmod 600 @W@/d/m && stat -c %a @W@/d/m'"
check "truncate"         "sh -c 'echo abcdef > @W@/d/t && truncate -s 3 @W@/d/t && wc -c < @W@/d/t'"
check "uname"            "uname -s"

if [ "$FAILS" -ne 0 ]; then
  echo "$FAILS test(s) failed"
  echo "--- rsysd log ---"
  cat "$LOG"
  exit 1
fi
echo "all tests passed"
