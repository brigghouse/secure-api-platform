#!/usr/bin/env bash
# Create the first (admin) account on a fresh instance and print an access token for it.
# Used by the DAST job; the password is random and never leaves this run.
set -euo pipefail
base="${1:-http://127.0.0.1:8000}"
password="$(openssl rand -hex 24)"
curl -fsS -o /dev/null -X POST "$base/auth/register" -H 'content-type: application/json' \
  -d "{\"username\":\"dast-admin\",\"password\":\"$password\"}"
curl -fsS -X POST "$base/auth/token" --data-urlencode "username=dast-admin" --data-urlencode "password=$password" \
  | python3 -c 'import json, sys; print(json.load(sys.stdin)["access_token"])'
