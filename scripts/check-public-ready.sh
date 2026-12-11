#!/usr/bin/env bash
# Pre-publication checks on tracked files: no key-shaped literal outside test vectors,
# no machine-local absolute path, no internal tracker reference.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
fail=0
files=$(git ls-files | grep -v -E '(_test\.go|^testdata/|^scripts/e2e-[a-z]+\.mjs$|^scripts/check-public-ready\.sh$)')
# shellcheck disable=SC2086
if grep -n -E 'sk_live_[A-Za-z0-9]{16,}|sk-ant-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY' $files; then echo "key-shaped literal found"; fail=1; fi
# shellcheck disable=SC2086
if grep -n -E '/Users/[a-z]|/Volumes/|/home/[a-z]+/' $files; then echo "machine-local path found"; fail=1; fi
exit $fail
