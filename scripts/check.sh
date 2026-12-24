#!/usr/bin/env bash
# Run the fast local subset of CI (.github/workflows/ci.yml) and list what failed.
#
# CI stays the authority, with its own pinned toolchain. This is the subset a
# laptop can run before pushing. Every step whose tools are present runs, even
# after one fails, so one run lists every failure. The full cargo test suite
# takes over an hour on a loaded machine; --no-test skips it for a fast check
# (fmt, clippy, scripts).
#
# Needs cargo, rustfmt, clippy, git, python3, node, npm and shasum. It names a
# missing one and does not run the steps that use it.
#
# Runs (ci.yml job in brackets):
#   fmt             cargo fmt --all -- --check                      [check]
#   clippy          cargo clippy --workspace --all-targets -- -D warnings  [check]
#   test            cargo test --workspace --no-fail-fast (not with --no-test)  [check]
#   check-test      scripts/test-check.sh, this script's own test      [openspec]
#   metrics-check-test  scripts/test-check-metrics-isolation.sh     [check]
#   changelog-test  scripts/test-check-changelog-sections.sh        [changelog]
#   changelog       scripts/check-changelog-sections.sh <base>      [changelog]
#   changes-test    scripts/test-prepare-release.sh                 [changelog]
#   changes         scripts/fold-changes.py --check                 [changelog]
#   openspec        scripts/openspec.sh validate --all --strict     [openspec]
#                   (the first run does an npm ci of the pinned CLI, so needs network)
#   rea-generator   python3 -I scripts/test_generate_rea_local_tools.py  [openspec]
#   openspec-localize  scripts/openspec-localize.sh changes nothing [openspec]
#                   (runs in place: it can rewrite .claude and .agents/skills)
#
# Left to CI: the Windows leg, the release-profile timing budgets
# (CADENCE_TIMING_TESTS=1, a full --release build), and
# check-metrics-isolation.sh against the default config dir, which only means
# something on a runner that started with no ledgers.
#
# Usage: scripts/check.sh [--no-test] [BASE]
#   BASE is the changelog check's base ref, default origin/main.
# Exit 0 when every step passed, 1 when any failed, 2 on a usage error, 69 when
# none failed but a missing tool kept some from running. `session stop-check`
# reads 69 as "this machine cannot run the check" and lets the worker stop.
set -uo pipefail

run_test_suite=1
base=
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h | --help | help)
      sed -n '2,/^set -uo/p' "${BASH_SOURCE[0]}" | sed -e '$d' -e 's/^# \{0,1\}//'
      exit 0
      ;;
    --no-test) run_test_suite=0 ;;
    -*)
      echo "check.sh: unknown option: $1 (see --help)" >&2
      exit 2
      ;;
    *)
      if [[ -n "$base" ]]; then
        echo "check.sh: only one BASE is allowed, got: $base $1 (see --help)" >&2
        exit 2
      fi
      base="$1"
      ;;
  esac
  shift
done
base="${base:-origin/main}"

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root" || exit 1

# rustup installs cargo here, and a non-login shell may not have it on PATH.
PATH="${HOME:-}/.cargo/bin:${PATH}"

failed=()
# Tools that are not installed, and the steps that did not run for want of one.
missing=()
not_run=()

# step <name> <command...>: run one check, record its name when it fails.
step() {
  local name="$1" start rc
  shift
  printf '==> %s\n' "$name"
  start=$SECONDS
  "$@"
  rc=$?
  if [[ $rc -eq 0 ]]; then
    printf '    ok (%ss)\n' "$((SECONDS - start))"
  else
    printf '    FAIL: %s (exit %s, %ss)\n' "$name" "$rc" "$((SECONDS - start))"
    failed+=("$name")
  fi
}

# step_with "<tools>" <name> <command...>: a step that needs those tools.
step_with() {
  local tools=" $1 " tool
  shift
  for tool in ${missing[@]+"${missing[@]}"}; do
    if [[ "$tools" == *" $tool "* ]]; then
      printf '==> %s\n    NOT RUN: %s is missing\n' "$1" "$tool"
      not_run+=("$1")
      return
    fi
  done
  step "$@"
}

# Tried from / too: a broken .cargo/config.toml here fails every cargo command,
# and must fail its steps instead of reading as a missing component.
has_component() {
  cargo "$1" --version >/dev/null 2>&1 || (cd / && cargo "$1" --version) >/dev/null 2>&1
}

find_missing_tools() {
  local tool
  for tool in cargo git python3 node npm shasum; do
    command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
  done
  if command -v cargo >/dev/null 2>&1; then
    has_component fmt || missing+=(rustfmt)
    has_component clippy || missing+=(clippy)
  fi
  if [[ ${#missing[@]} -gt 0 ]]; then
    printf 'missing tool: %s\n' "${missing[@]}"
  fi
}

# A Claude session can export these, and each exempts guards, so block
# assertions pass or fail for the wrong reason (same list as `make test`).
run_tests() {
  env -u CADENCE_DISABLE -u CADENCE_ALLOW_MAIN -u CADENCE_BYPASS \
    cargo test --workspace --no-fail-fast
}

check_changelog() {
  if ! git rev-parse --verify --quiet "${base}^{commit}" >/dev/null; then
    echo "    base ref '${base}' not found; run: git fetch origin"
    return 1
  fi
  bash scripts/check-changelog-sections.sh "$base"
}

# CI runs the localize script on a clean checkout and fails on any diff. Here
# the tree may hold uncommitted or untracked work, so compare a snapshot of the
# tracked diff plus untracked file contents before and after. git lists a nested
# checkout (a worktree under .claude) as one directory, which has no content to
# hash. A hashing error fails the step: an empty snapshot would match itself.
localize_snapshot() {
  local file
  git diff --no-ext-diff -- .claude .agents/skills || return 1
  git ls-files -o --exclude-standard -z -- .claude .agents/skills |
    while IFS= read -r -d '' file; do
      if [[ -f "$file" ]]; then printf '%s\0' "$file"; fi
    done |
    xargs -0 shasum --
}

check_openspec_localize() {
  local before after
  before="$(localize_snapshot)" || return 1
  bash scripts/openspec-localize.sh || return 1
  after="$(localize_snapshot)" || return 1
  if [[ "$before" != "$after" ]]; then
    echo "    generated OpenSpec skills are not localized to the pinned CLI;"
    echo "    scripts/openspec-localize.sh rewrote them: review and commit the result"
    return 1
  fi
}

find_missing_tools
step_with "cargo rustfmt" fmt cargo fmt --all -- --check
step_with "cargo clippy" clippy cargo clippy --workspace --all-targets -- -D warnings
if [[ $run_test_suite -eq 1 ]]; then
  step_with "cargo git" test run_tests
else
  printf '==> test\n    skipped (--no-test)\n'
fi
step_with "git shasum" check-test bash scripts/test-check.sh
step_with "git" metrics-check-test bash scripts/test-check-metrics-isolation.sh
step_with "git" changelog-test bash scripts/test-check-changelog-sections.sh
step_with "git python3" changes-test bash scripts/test-prepare-release.sh
step_with "git python3" changes python3 scripts/fold-changes.py --check
step_with "git" changelog check_changelog
step_with "node npm" openspec bash scripts/openspec.sh validate --all --strict --no-interactive
step_with "python3 node" rea-generator python3 -I scripts/test_generate_rea_local_tools.py
step_with "git shasum" openspec-localize check_openspec_localize

echo
if [[ ${#not_run[@]} -gt 0 ]]; then
  echo "check.sh: ${#not_run[@]} not run for want of a tool:"
  printf '  - %s\n' "${not_run[@]}"
fi
if [[ ${#failed[@]} -gt 0 ]]; then
  echo "check.sh: ${#failed[@]} failed:"
  printf '  - %s\n' "${failed[@]}"
  exit 1
fi
if [[ ${#not_run[@]} -gt 0 ]]; then
  exit 69
fi
echo "check.sh: all steps passed"
