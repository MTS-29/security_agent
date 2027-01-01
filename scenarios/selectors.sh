#!/usr/bin/env bash
# One attack in the sandbox. Run from the repo root:  bash scenarios/selectors.sh
# SC-02: a test trail is told to stop recording management events. The real trail is not touched.
# Creates temporary admin roles and a test trail, and removes them again on exit.
set -euo pipefail
export AWS_PROFILE=secagent-tf AWS_REGION=ap-south-1 AWS_PAGER=""
TECH=aws.defense-evasion.cloudtrail-event-selectors

log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" >> scenarios/timeline.log; }

cleanup() {
  echo "== cleanup"
  if stratus cleanup "$TECH"; then log "cleanup $TECH"; else echo "CHECK: cleanup of $TECH failed"; fi
  terraform -chdir=scenarios/actors destroy -auto-approve -no-color | tail -2 || echo "CHECK: destroy failed"
}

ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
trap cleanup EXIT

echo "== setup"
terraform -chdir=scenarios/actors init -input=false -no-color >/dev/null
terraform -chdir=scenarios/actors apply -auto-approve -no-color | tail -2
stratus warmup "$TECH"
sleep 60   # new roles need a moment before they can be assumed

echo "== SC-02: management events switched off"
creds=$(aws sts assume-role --role-arn "arn:aws:iam::$ACCOUNT:role/eng-06" --role-session-name eng-06 \
  --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text)   # never printed
read -r id secret token <<<"$creds"
log "sc-start SC-02"
sleep 3
env -u AWS_PROFILE AWS_ACCESS_KEY_ID="$id" AWS_SECRET_ACCESS_KEY="$secret" AWS_SESSION_TOKEN="$token" \
  stratus detonate "$TECH"
sleep 3
log "sc-end SC-02"
echo "== done; logs reach S3 in about 15 minutes"
