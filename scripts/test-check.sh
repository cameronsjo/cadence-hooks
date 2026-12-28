#!/usr/bin/env bash
# Exercise scripts/check.sh in a throwaway repo where every tool it calls is a
# stub, so an edit that drops --no-test, stops at the first failure or stops
# noticing a rewritten skill is caught.
#
# Usage: bash scripts/test-check.sh [repo-root]
set -uo pipefail

root="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
# A git hook run from a linked worktree exports these, and they outrank
# `git -C`: the commit below would land on the caller's branch.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
fails=0

check() { # <name> <command...>: ok when the command succeeds
  local name="$1"
  shift
  if "$@"; then
    echo "ok   - $name"
  else
    echo "FAIL - $name"
    printf '%s\n' "$out" | sed 's/^/       /'
    fails=$((fails + 1))
  fi
}

# --- the throwaway repo -------------------------------------------------------

ws="$TMP/ws"
bin="$TMP/bin"
calls="$TMP/calls"
mkdir -p "$ws/scripts" "$ws/.claude/skills" "$bin" "$TMP/home"
cp "$root/scripts/check.sh" "$ws/scripts/check.sh"

stub() { # <path>: log the call, then fail when $STUB_FAIL holds its line
  cat >"$1" <<'STUB'
#!/usr/bin/env bash
line="$(basename "$0")${*:+ $*}"
printf '%s\n' "$line" >>"$STUB_CALLS"
[[ "$line" == "cargo test"* ]] &&
  printf 'env %s|%s|%s\n' "${CADENCE_DISABLE:-}" "${CADENCE_ALLOW_MAIN:-}" "${CADENCE_BYPASS:-}" >>"$STUB_CALLS"
while IFS= read -r want; do
  [[ -n "$want" && "$line" == "$want"* ]] && exit 1
done <<<"${STUB_FAIL:-}"
exit 0
STUB
  chmod +x "$1"
}
for tool in cargo python3 node npm; do stub "$bin/$tool"; done
for script in test-check test-check-metrics-isolation test-check-changelog-sections \
  test-prepare-release check-changelog-sections openspec openspec-localize; do
  stub "$ws/scripts/$script.sh"
done
echo "tracked" >"$ws/.claude/skills/tracked.md"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
git init -q "$ws"
git -C "$ws" add -A
git -C "$ws" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false \
  commit -qm init
git -C "$ws" update-ref refs/remotes/origin/main HEAD

run() { # [VAR=value...] -- [check.sh args...]: output in $out, exit in $rc
  local envs=()
  while [[ "$1" != "--" ]]; do
    envs+=("$1")
    shift
  done
  shift
  : >"$calls"
  # HOME is a scratch dir because check.sh puts $HOME/.cargo/bin first on PATH.
  out="$(env HOME="$TMP/home" PATH="$bin:$PATH" STUB_CALLS="$calls" \
    ${envs[@]+"${envs[@]}"} bash "$ws/scripts/check.sh" "$@" 2>&1)"
  rc=$?
}
exits() { [[ "$rc" -eq "$1" ]]; }
says() { grep -qF -- "$1" <<<"$out"; }
lists() { grep -qxF -- "  - $1" <<<"$out"; }
lists_only() { [[ "$(grep -c '^  - ' <<<"$out")" -eq 1 ]] && lists "$1"; }
called() { grep -qF -- "$1" "$calls"; }
not() { ! "$@"; }

# --- which steps run ----------------------------------------------------------

run --
check "a clean run passes" exits 0
check "the default runs the test suite" called "cargo test --workspace --no-fail-fast"
check "the default base is origin/main" called "check-changelog-sections.sh origin/main"

want="fmt clippy test check-test metrics-check-test changelog-test changes-test changes changelog openspec rea-generator openspec-localize"
check "every step runs, in order" test "$(sed -n 's/^==> //p' <<<"$out" | xargs)" = "$want"

run CADENCE_DISABLE=x CADENCE_ALLOW_MAIN=1 CADENCE_BYPASS=1 --
check "the suite runs without the guard exemptions" grep -qxF "env ||" "$calls"

run -- --no-test
check "--no-test passes" exits 0
check "--no-test makes no cargo test call" not called "cargo test"
check "--no-test still runs clippy" called "cargo clippy --workspace --all-targets -- -D warnings"
check "--no-test says it skipped the suite" says "skipped (--no-test)"

run -- --no-test HEAD
check "a BASE argument reaches the changelog check" called "check-changelog-sections.sh HEAD"

# --- failures -----------------------------------------------------------------

run "STUB_FAIL=cargo clippy --workspace" --
check "one failing step exits 1" exits 1
check "and is the only one listed" lists_only clippy
check "and the steps after it still run" called "openspec-localize.sh"

run "STUB_FAIL=cargo fmt --all"$'\n'"cargo test"$'\n'"openspec.sh" --
check "every failing step is listed" eval 'exits 1 && lists fmt && lists test && lists openspec'

run -- --no-test no-such-ref
check "an unknown BASE fails the changelog step" eval 'exits 1 && lists_only changelog'

# --- usage errors -------------------------------------------------------------

run -- --no-test HEAD HEAD
check "a second BASE is a usage error" eval 'exits 2 && says "only one BASE"'
check "and nothing runs" not called cargo
run -- --no-tests
check "an unknown option is a usage error" eval 'exits 2 && says "unknown option"'

# --- openspec-localize --------------------------------------------------------

localize="$ws/scripts/openspec-localize.sh"
echo "mine" >"$ws/.claude/skills/untracked.md"
git init -q "$ws/.claude/nested"
run -- --no-test
check "a localizer that changes nothing passes beside untracked work" exits 0

run STUB_FAIL=openspec-localize.sh -- --no-test
check "a localizer that fails, fails the step" eval 'exits 1 && lists_only openspec-localize'

rewrites() { printf '#!/usr/bin/env bash\necho rewritten >>".claude/skills/%s"\n' "$1" >"$localize"; }
rewrites untracked.md
run -- --no-test
check "rewriting an untracked skill fails the step" eval 'exits 1 && lists_only openspec-localize'
rewrites tracked.md
run -- --no-test
check "rewriting a tracked skill fails the step" eval 'exits 1 && lists openspec-localize'
stub "$localize"

# shasum itself failing would leave two equal, empty snapshots.
stub "$bin/shasum"
run STUB_FAIL=shasum -- --no-test
check "a hashing error fails the step" eval 'exits 1 && lists_only openspec-localize'
rm "$bin/shasum"

# A PATH with everything but shasum.
bare="$TMP/bare"
mkdir "$bare"
for tool in bash env git dirname basename sed xargs; do
  ln -s "$(command -v "$tool")" "$bare/$tool"
done
run "PATH=$bin:$bare" -- --no-test
check "a missing tool alone exits 69 and names the steps it kept from running" \
  eval 'exits 69 && lists check-test && lists openspec-localize && says "missing tool: shasum"'
check "and the steps that do not need it still run" called "openspec.sh"
run "PATH=$bin:$bare" "STUB_FAIL=cargo clippy --workspace" -- --no-test
check "a failure beside a missing tool still exits 1" eval 'exits 1 && lists clippy'

echo
if [[ "$fails" -gt 0 ]]; then
  echo "test-check.sh: $fails failed"
  exit 1
fi
echo "test-check.sh: all passed"
