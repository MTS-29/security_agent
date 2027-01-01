#!/usr/bin/env bash
# Two attacks in the sandbox. Run from the repo root:  bash scenarios/attacks.sh
# SC-04: a new access key on an existing IAM user.  SC-05: a role's trust opened to Stratus's outside account.
# Creates temporary admin roles, a user and a role, and removes them again on exit.
set -euo pipefail
export AWS_PROFILE=secagent-tf AWS_REGION=ap-south-1 AWS_PAGER=""
USER_TECH=aws.persistence.iam-backdoor-user
ROLE_TECH=aws.persistence.iam-backdoor-role

log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" >> scenarios/timeline.log; }

cleanup() {
  echo "== cleanup"
  for tech in "$USER_TECH" "$ROLE_TECH"; do
    if stratus cleanup "$tech"; then log "cleanup $tech"; else echo "CHECK: cleanup of $tech failed"; fi
  done
  terraform -chdir=scenarios/actors destroy -auto-approve -no-color | tail -2 || echo "CHECK: destroy failed"
}

detonate() {   # detonate SCENARIO ROLE TECHNIQUE   (credentials stay in memory, never printed)
  local sid=$1 role=$2 tech=$3 id secret token creds
  creds=$(aws sts assume-role --role-arn "arn:aws:iam::$ACCOUNT:role/$role" --role-session-name "$role" \
    --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text)
  read -r id secret token <<<"$creds"
  log "sc-start $sid"
  sleep 3
  env -u AWS_PROFILE AWS_ACCESS_KEY_ID="$id" AWS_SECRET_ACCESS_KEY="$secret" AWS_SESSION_TOKEN="$token" \
    stratus detonate "$tech" >/dev/null      # its output can contain the new secret key
  sleep 3
  log "sc-end $sid"
}

ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
trap cleanup EXIT

echo "== setup"
terraform -chdir=scenarios/actors init -input=false -no-color >/dev/null
terraform -chdir=scenarios/actors apply -auto-approve -no-color | tail -2
stratus warmup "$USER_TECH"
stratus warmup "$ROLE_TECH"
sleep 60   # new roles need a moment before they can be assumed

echo "== SC-04: key on an existing user"
detonate SC-04 eng-04 "$USER_TECH"
sleep 30
echo "== SC-05: role trust opened"
detonate SC-05 eng-05 "$ROLE_TECH"
echo "== done; logs reach S3 in about 15 minutes"
