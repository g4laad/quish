#!/usr/bin/env bash
set -euo pipefail

# Root inside the disposable test image only. Serialize access to login homes,
# the worker socket directory and PAM session accounting.
test_cmd=(cargo test --locked --offline --release -p quish-server --test privsep_e2e)
opts=(--ignored --nocapture --test-threads=1)

echo 'Production without PAM (public keys only)'
"${test_cmd[@]}" -- "${opts[@]}" composite_minimum_privsep pubkey_auth_as_root_privsep preauth_baseline \
  account_with_a_missing_shell locked_account check_config_refuses

echo 'Production with PAM'
"${test_cmd[@]}" --features pam -- "${opts[@]}"
