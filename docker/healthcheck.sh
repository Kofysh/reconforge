#!/bin/sh
set -eu

[ -n "${RECONFORGE__SERVER__TOKEN:-}" ] || exit 1
response="$(curl --fail --silent --show-error \
  --header "Authorization: Bearer ${RECONFORGE__SERVER__TOKEN}" \
  http://127.0.0.1:8080/api/v1/health)"
printf '%s' "$response" | grep -Eq '"status"[[:space:]]*:[[:space:]]*"ok"'
printf '%s' "$response" | grep -Eq '"database"[[:space:]]*:[[:space:]]*true'
