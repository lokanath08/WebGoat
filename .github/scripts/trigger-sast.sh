#!/usr/bin/env bash
# Find/create the PR's SAST campaign, start a scan, wait, then apply the security gate.
# Exit codes: 0 = gate passed, 1 = gate failed (confirmed findings over MAX_CRITICAL/MAX_HIGH), 2 = API/setup error.
set -euo pipefail

: "${INSPYRED_URL:?set repo variable INSPYRED_URL}"
: "${INSPYRED_PROJECT_ID:?set repo variable INSPYRED_PROJECT_ID}"
: "${PR_NUMBER:?}" "${PR_BRANCH:?}" "${PR_SHA:?}" "${REPO_URL:?}"

API="${INSPYRED_URL%/}/api"
SLUG="pr-${PR_NUMBER}"
if [ -n "${INSPYRED_TOKEN:-}" ]; then
  AUTH=(-H "Authorization: Bearer ${INSPYRED_TOKEN}")
elif [ -n "${INSPYRED_SESSION:-}" ]; then
  AUTH=(-H "Cookie: cp_session=${INSPYRED_SESSION}")
else
  echo "::error::set repo secret INSPYRED_TOKEN or INSPYRED_SESSION"; exit 2
fi
AUTH+=(-H "Content-Type: application/json")

# Prints the response body; exits non-zero (with body) on HTTP >= 400.
call() {
  local method=$1 url=$2 body=${3:-} extra=("${@:4}")
  local out code
  out=$(mktemp)
  code=$(curl -sS -o "$out" -w '%{http_code}' -X "$method" "${AUTH[@]}" ${extra[@]+"${extra[@]}"} \
    ${body:+--data "$body"} "$url")
  if [ "$code" -ge 400 ]; then
    echo "::error::$method $url -> HTTP $code: $(cat "$out")" >&2
    rm -f "$out"
    return 1
  fi
  # The console API wraps bodies as {"data": ..., "trace_id": ...}; return the inner payload.
  jq -c 'if type == "object" and has("data") and has("trace_id") then .data else . end' "$out" 2>/dev/null || cat "$out"
  rm -f "$out"
}

find_campaign() {
  local resp
  resp=$(call GET "$API/projects/$INSPYRED_PROJECT_ID/campaigns")
  # Accept a bare array or {items|data|campaigns:[...]}; null list = no campaigns.
  if ! jq -e 'type == "array" or type == "object"' >/dev/null 2>&1 <<<"$resp"; then
    echo "::error::campaign list is not JSON: ${resp:0:300}" >&2
    return 1
  fi
  echo "campaign list shape: $(jq -c 'if type == "array" then "array[\(length)] of \(.[0] | type)" else keys end' <<<"$resp")" >&2
  # Search at any depth so the lookup doesn't depend on the response wrapper.
  jq -r --arg s "$SLUG" \
    '[.. | objects | select(.slug? == $s and has("id")) | .id] | .[0] // empty' <<<"$resp"
}

echo "PR #$PR_NUMBER  branch=$PR_BRANCH  commit=$PR_SHA"

CAMPAIGN_ID=$(find_campaign)
if [ -z "$CAMPAIGN_ID" ]; then
  echo "Creating campaign $SLUG ..."
  body=$(jq -n --arg n "PR-$PR_NUMBER ($PR_BRANCH)" --arg s "$SLUG" \
    --arg u "$REPO_URL" --arg b "$PR_BRANCH" \
    '{name:$n, slug:$s, category:"Codebase Validation",
      repository:{url:$u, branch:$b, auth_method:"none"}}')
  # 409 = another run created it first; fall back to lookup.
  if created=$(call POST "$API/projects/$INSPYRED_PROJECT_ID/campaigns" "$body" 2>/dev/null); then
    CAMPAIGN_ID=$(jq -r '.id // empty' <<<"$created")
  else
    CAMPAIGN_ID=$(find_campaign)
  fi
fi
[ -n "$CAMPAIGN_ID" ] || { echo "::error::could not create or find campaign $SLUG"; exit 2; }
echo "Campaign: $CAMPAIGN_ID"

# Bulk upsert: safe every run, and keeps the campaign in sync with the models file.
if [ -n "${MODELS_FILE:-}" ] && [ -f "$MODELS_FILE" ]; then
  call PUT "$API/campaigns/$CAMPAIGN_ID/models" "$(jq -c . "$MODELS_FILE")" >/dev/null
  echo "Models applied from $MODELS_FILE"
fi

# Same PR + same commit → same key, so a re-run returns the existing scan.
SCAN=$(call POST "$API/projects/$INSPYRED_PROJECT_ID/pentests" \
  "$(jq -n --arg c "$CAMPAIGN_ID" '{campaign_id:$c}')" \
  -H "Idempotency-Key: $SLUG-$PR_SHA")
SCAN_ID=$(jq -r '.id' <<<"$SCAN")
[ -n "$SCAN_ID" ] && [ "$SCAN_ID" != "null" ] || { echo "::error::scan not created: $SCAN"; exit 2; }
echo "SAST scan started: $SCAN_ID"

[ "${WAIT_FOR_RESULT:-true}" = "true" ] || exit 0

for _ in $(seq 1 80); do   # 80 x 30 s = 40 min
  st=$(call GET "$API/pentests/$SCAN_ID/status")
  status=$(jq -r '.status' <<<"$st")
  echo "status: $status"
  case "$status" in
    completed)
      echo "Findings: $(jq -r '.findings_count' <<<"$st")"
      echo "Severity: $(jq -c '.severity_summary' <<<"$st")"

      # Only thresholds that are set get sent; an unset one means that severity is not gated.
      q=""
      [ -n "${MAX_CRITICAL:-}" ] && q="${q}&max_critical=$MAX_CRITICAL"
      [ -n "${MAX_HIGH:-}" ] && q="${q}&max_high=$MAX_HIGH"
      gate=$(call GET "$API/pentests/$SCAN_ID/gate?${q#&}") || { echo "::error::gate API call failed"; exit 2; }
      passed=$(jq -r '.passed' <<<"$gate")
      echo "Gate: confirmed=$(jq -c '.confirmed' <<<"$gate") needs_review=$(jq -c '.needs_review' <<<"$gate") thresholds=$(jq -c '.thresholds' <<<"$gate") passed=$passed"

      {
        echo "### SAST scan (POC) — PR #$PR_NUMBER"
        echo "- Scan ID: \`$SCAN_ID\`"
        echo "- Findings: $(jq -r '.findings_count' <<<"$st")"
        echo "- Confirmed: \`$(jq -c '.confirmed' <<<"$gate")\`"
        echo "- Needs review (not gated): \`$(jq -c '.needs_review' <<<"$gate")\`"
        echo "- Thresholds: \`$(jq -c '.thresholds' <<<"$gate")\`"
        if [ "$passed" = "true" ]; then echo "- Gate: ✅ passed"; else echo "- Gate: ❌ failed — $(jq -r '.reasons // [] | join("; ")' <<<"$gate")"; fi
      } >> "${GITHUB_STEP_SUMMARY:-/dev/null}"

      if [ "$passed" != "true" ]; then
        echo "::error::Security gate failed: $(jq -r '.reasons // [] | join("; ")' <<<"$gate")"
        exit 1
      fi
      echo "Security gate passed"
      exit 0 ;;
    failed|aborted|cancelled)
      echo "::error::scan ended with status $status"; exit 2 ;;
  esac
  sleep 30
done
echo "::warning::scan still running after 40 min; check it in the UI (scan $SCAN_ID)"
