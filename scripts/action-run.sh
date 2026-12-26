#!/usr/bin/env bash
set -euo pipefail

ACTION_DIR="$(cd "$(dirname "$0")/.." && pwd)"
export PYTHONPATH="${ACTION_DIR}/src${PYTHONPATH:+:${PYTHONPATH}}"

ARGS=("${INPUT_PATH:-.}" "--provider" "${INPUT_PROVIDER:-auto}" "--fail-on" "${INPUT_FAIL_ON:-high}")

if [ -n "${INPUT_IGNORE:-}" ]; then
  IFS=',' read -ra RULES <<< "${INPUT_IGNORE}"
  for r in "${RULES[@]}"; do
    r_trimmed="$(echo "$r" | xargs)"
    if [ -n "$r_trimmed" ]; then
      ARGS+=("--ignore" "$r_trimmed")
    fi
  done
fi

if [ -n "${INPUT_SARIF_FILE:-}" ]; then
  python3 -m remmap_iam_audit "${ARGS[@]}" --format sarif --output "${INPUT_SARIF_FILE}"
else
  python3 -m remmap_iam_audit "${ARGS[@]}" --format text
fi
