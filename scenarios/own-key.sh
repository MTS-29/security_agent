#!/usr/bin/env bash
# One harmless scenario in the sandbox. Run from the repo root:  bash scenarios/own-key.sh
# BN-06: an engineer creates a second access key for their own IAM user (the look-alike of SC-04).
# Creates a temporary IAM user that may only manage its own keys, and removes it again on exit.
set -euo pipefail
export AWS_PROFILE=secagent-tf AWS_REGION=ap-south-1 AWS_PAGER=""
ENG=eng-09

log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" >> scenarios/timeline.log; }

cleanup() {
  echo "== cleanup"
  for key in $(aws iam list-access-keys --user-name "$ENG" \
      --query 'AccessKeyMetadata[].AccessKeyId' --output text); do
    aws iam delete-access-key --user-name "$ENG" --access-key-id "$key" || echo "CHECK: key not deleted"
  done
  aws iam delete-user-policy --user-name "$ENG" --policy-name own-keys || echo "CHECK: policy not deleted"
  aws iam delete-user --user-name "$ENG" || echo "CHECK: user not deleted"
}

ACCOUNT=$(aws sts get-caller-identity --query Account --output text)

echo "== setup"
aws iam create-user --user-name "$ENG" --query User.UserName --output text
trap cleanup EXIT
aws iam put-user-policy --user-name "$ENG" --policy-name own-keys --policy-document \
  "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"iam:CreateAccessKey\",\"Resource\":\"arn:aws:iam::$ACCOUNT:user/$ENG\"}]}"
creds=$(aws iam create-access-key --user-name "$ENG" \
  --query 'AccessKey.[AccessKeyId,SecretAccessKey]' --output text)   # kept in memory, never printed
read -r id secret <<<"$creds"
sleep 30   # a new key needs a moment before it works

echo "== BN-06: own access key"
log bn-start BN-06
sleep 3
env -u AWS_PROFILE -u AWS_SESSION_TOKEN AWS_ACCESS_KEY_ID="$id" AWS_SECRET_ACCESS_KEY="$secret" \
  aws iam create-access-key --user-name "$ENG" --query AccessKey.AccessKeyId --output text >/dev/null
sleep 3
log bn-end BN-06
echo "== done; logs reach S3 in about 15 minutes"
