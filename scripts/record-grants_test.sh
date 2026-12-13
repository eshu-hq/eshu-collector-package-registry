#!/usr/bin/env bash
# Regression test for scripts/record-grants.sh: verifies all nine package_registry.*
# grant invocations default to version 0.2.0 and collector kind scope.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

log_file="$tmp_dir/eshu.log"
cat > "$tmp_dir/eshu" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${TEST_LOG_FILE:?}"
EOF
chmod +x "$tmp_dir/eshu"

TEST_LOG_FILE="$log_file" \
  COMPONENT_HOME="$tmp_dir/home" \
  ESHU="$tmp_dir/eshu" \
  bash "$script_dir/record-grants.sh"

line_count="$(wc -l < "$log_file")"
if [ "$line_count" -ne 9 ]; then
  echo "expected 9 grant calls, got $line_count" >&2
  exit 1
fi
if [ "$(grep -c -- '--version 0.2.0' "$log_file")" -ne 9 ]; then
  echo "expected default --version 0.2.0 on every call" >&2
  exit 1
fi
if [ "$(grep -c -- '--scope package_registry' "$log_file")" -ne 9 ]; then
  echo "expected --scope package_registry on every call" >&2
  exit 1
fi
