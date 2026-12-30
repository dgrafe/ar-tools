#!/usr/bin/env bash
set -u

wallet_bin="$1"
drive_bin="$2"
fuse_bin="${3:-}"

failures=0

run_case() {
  local desc="$1"
  local expected_rc="$2"
  local pattern="$3"
  shift 3

  local output rc
  output=$("$@" 2>&1)
  rc=$?
  if [ "$rc" -ne "$expected_rc" ]; then
    echo "FAIL: $desc: expected exit $expected_rc, got $rc"
    printf '%s\n' "$output"
    failures=$((failures + 1))
    return
  fi
  if [ -n "$pattern" ] && ! printf '%s' "$output" | grep -q -- "$pattern"; then
    echo "FAIL: $desc: output missing pattern '$pattern'"
    printf '%s\n' "$output"
    failures=$((failures + 1))
    return
  fi
  echo "ok: $desc"
}

tmpdir=$(mktemp -d /tmp/artools-cli-smoke-XXXXXX)
trap 'rm -rf "$tmpdir"' EXIT
chmod 700 "$tmpdir"

umask 077
printf '%s\n' 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about' > "$tmpdir/mnemonic"
printf '%s\n' 'test-password' > "$tmpdir/password"
chmod 600 "$tmpdir/mnemonic" "$tmpdir/password"
printf '%s\n' 'weak-password' > "$tmpdir/weak-password"
chmod 644 "$tmpdir/weak-password"

run_case "ar-wallet help" 0 "Usage:" "$wallet_bin" --help
run_case "ar-wallet version" 0 "ar-tools " "$wallet_bin" version
run_case "ar-wallet unknown command" 1 "unknown command" "$wallet_bin" no-such-command
run_case "ar-wallet unknown global option" 2 "unknown global option" "$wallet_bin" balance --bogus
run_case "ar-wallet rejects inline mnemonic" 2 "unknown global option" "$wallet_bin" address --mnemonic "inline phrase"
run_case "ar-wallet create-mnemonic rejects args" 1 "takes no options" "$wallet_bin" create-mnemonic extra

run_case "ar-drive help" 0 "Usage:" "$drive_bin" --help
run_case "ar-drive version" 0 "ar-tools " "$drive_bin" version
run_case "ar-drive unknown command" 1 "unknown command" "$drive_bin" no-such-command
run_case "ar-drive unknown global option" 2 "unknown global option" "$drive_bin" list-drives --bogus
run_case "ar-drive command help" 0 "list-drives" "$drive_bin" list-drives --help
run_case "ar-drive download help mentions --out" 0 "--out" "$drive_bin" download --help
run_case "ar-drive --out passes wallet scan" 1 "unknown option '--out'" \
  "$drive_bin" list-drives --mnemonic-file "$tmpdir/mnemonic" --out foo
run_case "ar-drive rejects inline password" 1 "unknown option 'inline'" \
  "$drive_bin" list-drives --mnemonic-file "$tmpdir/mnemonic" --password inline
run_case "ar-drive rejects conflicting password sources" 1 "choose only one" \
  "$drive_bin" list-drives --mnemonic-file "$tmpdir/mnemonic" \
  --password-file "$tmpdir/password" --password-stdin
run_case "ar-drive rejects conflicting mnemonic sources" 2 "choose only one" \
  "$drive_bin" list-drives --mnemonic-file "$tmpdir/mnemonic" --mnemonic-stdin
run_case "ar-drive rejects weak password file" 1 "owner-only" \
  "$drive_bin" list-drives --mnemonic-file "$tmpdir/mnemonic" \
  --password-file "$tmpdir/weak-password"

if [ -n "$fuse_bin" ]; then
  run_case "ar-fuse help" 0 "Usage:" "$fuse_bin" --help
  run_case "ar-fuse version" 0 "ar-tools " "$fuse_bin" version
  run_case "ar-fuse unknown command" 1 "unknown command" "$fuse_bin" no-such-command
  run_case "ar-fuse mount help" 0 "Usage:" "$fuse_bin" mount --help
  run_case "ar-fuse mount requires args" 1 "mount requires" "$fuse_bin" mount
fi

if [ "$failures" -ne 0 ]; then
  echo "$failures CLI smoke test(s) failed"
  exit 1
fi
echo "all CLI smoke tests passed"
