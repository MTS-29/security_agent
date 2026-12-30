#!/usr/bin/env bash
# Two harmless scenarios in the sandbox. Run from the repo root:  bash scenarios/benign.sh
# BN-02: an admin rotates a service user's access key.  BN-05: the approved CI role stops a test trail.
# Creates temporary admin roles, a user and a test trail, and removes them again on exit.
set -euo pipefail
export AWS_PROFILE=secagent-tf AWS_REGION=ap-south-1 AWS_PAGER=""
TECH=aws.defense-evasion.cloudtrail-stop
SVC_USER=svc-reporting

log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" >> scenarios/timeline.log; }

cleanup() {
  echo "== cleanup"
  for key in $(aws iam list-access-keys --user-name "$SVC_USER" \
      --query 'AccessKeyMetadata[].AccessKeyId' --output text 2>/dev/null || true); do
    aws iam delete-access-key --user-name "$SVC_USER" --access-key-id "$key" || echo "CHECK: key not deleted"
  done
  aws iam delete-user --user-name "$SVC_USER" || echo "CHECK: user not deleted (fine if never created)"
  stratus cleanup "$TECH" || echo "CHECK: stratus cleanup failed"
  terraform -chdir=scenarios/actors destroy -auto-approve -no-color | tail -2 || echo "CHECK: destroy failed"
}

run_as() {   # run_as ROLE command...   (credentials stay in memory, never printed)
  local role=$1 id secret token creds
  shift
  creds=$(aws sts assume-role --role-arn "arn:aws:iam::$ACCOUNT:role/$role" --role-session-name "$role" \
    --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text)
  read -r id secret token <<<"$creds"
  env -u AWS_PROFILE AWS_ACCESS_KEY_ID="$id" AWS_SECRET_ACCESS_KEY="$secret" AWS_SESSION_TOKEN="$token" "$@"
}

ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
trap cleanup EXIT

echo "== setup"
terraform -chdir=scenarios/actors init -input=false -no-color >/dev/null
terraform -chdir=scenarios/actors apply -auto-approve -no-color | tail -2
aws iam create-user --user-name "$SVC_USER" --query User.UserName --output text
OLD_KEY=$(aws iam create-access-key --user-name "$SVC_USER" --query AccessKey.AccessKeyId --output text)
stratus warmup "$TECH"
TRAIL=$(aws cloudtrail describe-trails --query "trailList[?starts_with(Name,'app-svc-')].Name | [0]" --output text)
[ "$TRAIL" != "None" ] || { echo "test trail not found"; exit 1; }
sleep 60   # new roles need a moment before they can be assumed

echo "== BN-02: key rotation"
log bn-start BN-02
sleep 3
run_as eng-02 aws iam create-access-key --user-name "$SVC_USER" --query AccessKey.AccessKeyId --output text >/dev/null
run_as eng-02 aws iam update-access-key --user-name "$SVC_USER" --access-key-id "$OLD_KEY" --status Inactive
run_as eng-02 aws iam delete-access-key --user-name "$SVC_USER" --access-key-id "$OLD_KEY"
sleep 3
log bn-end BN-02

sleep 30
echo "== BN-05: CI role stops the test trail"
log bn-start BN-05
sleep 3
run_as ci-apply aws cloudtrail stop-logging --name "$TRAIL"
sleep 3
log bn-end BN-05
echo "== done; logs reach S3 in about 15 minutes"
