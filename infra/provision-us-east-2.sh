#!/usr/bin/env bash
set -euo pipefail

REGION="${AWS_REGION:-us-east-2}"
ACCOUNT_ID="${AWS_ACCOUNT_ID:-$(aws sts get-caller-identity --query Account --output text)}"
BUCKET="${RECORDINGS_BUCKET:-lawdie-workflow-recordings}"
LOG_BUCKET="${S3_ACCESS_LOGS_BUCKET:-lawdie-s3-access-logs-${ACCOUNT_ID}-${REGION}}"
TABLE="${RECORDINGS_TABLE:-lawdie-workflow-recordings}"
DLQ_NAME="lawdie-workflow-recordings-dlq"
QUEUE_NAME="lawdie-workflow-recordings-jobs"
APP_ROLE="lawdie-workflow-recordings-app"
WORKER_ROLE="lawdie-workflow-recordings-worker"
RESOURCE_GROUP="lawdie-workflow-recorder"
SSM_PREFIX="/workflow-recorder/prod/backend"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
POLICIES_DIR="${SCRIPT_DIR}/policies"
RENDERED_DIR="$(mktemp -d)"
trap 'rm -rf "${RENDERED_DIR}"' EXIT

render_policy() {
  local src="$1"
  local dst="${RENDERED_DIR}/$(basename "${src}")"
  sed "s/\${AWS_ACCOUNT_ID}/${ACCOUNT_ID}/g" "${src}" > "${dst}"
  echo "${dst}"
}

echo "==> Verifying AWS identity (account=${ACCOUNT_ID}, region=${REGION})"
if [[ -z "${ACCOUNT_ID}" ]]; then
  echo "ERROR: Unable to resolve AWS account ID" >&2
  exit 1
fi

echo "==> 1. Provisioning isolated S3 bucket: ${BUCKET} (${REGION})"
if ! aws s3api head-bucket --bucket "${BUCKET}" --region "${REGION}" 2>/dev/null; then
  aws s3api create-bucket \
    --bucket "${BUCKET}" \
    --region "${REGION}" \
    --create-bucket-configuration "LocationConstraint=${REGION}"
fi

aws s3api put-public-access-block \
  --bucket "${BUCKET}" \
  --region "${REGION}" \
  --public-access-block-configuration "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"

aws s3api put-bucket-versioning \
  --bucket "${BUCKET}" \
  --region "${REGION}" \
  --versioning-configuration "Status=Enabled"

if ! aws s3api put-bucket-encryption \
  --bucket "${BUCKET}" \
  --region "${REGION}" \
  --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"},"BucketKeyEnabled":true,"BlockedEncryptionTypes":{"EncryptionType":["SSE-C"]}}]}' 2>/dev/null; then
  echo "    (BlockedEncryptionTypes unsupported by CLI/API here; applying standard AES256 + BucketKeyEnabled)"
  aws s3api put-bucket-encryption \
    --bucket "${BUCKET}" \
    --region "${REGION}" \
    --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"},"BucketKeyEnabled":true}]}'
fi

aws s3api put-bucket-policy \
  --bucket "${BUCKET}" \
  --region "${REGION}" \
  --policy "file://${POLICIES_DIR}/s3-bucket-policy.json"

aws s3api put-bucket-lifecycle-configuration \
  --bucket "${BUCKET}" \
  --region "${REGION}" \
  --lifecycle-configuration "file://${POLICIES_DIR}/s3-lifecycle.json"

aws s3api put-bucket-logging \
  --bucket "${BUCKET}" \
  --region "${REGION}" \
  --bucket-logging-status "{\"LoggingEnabled\":{\"TargetBucket\":\"${LOG_BUCKET}\",\"TargetPrefix\":\"${BUCKET}/\"}}"

aws s3api put-bucket-tagging \
  --bucket "${BUCKET}" \
  --region "${REGION}" \
  --tagging 'TagSet=[{Key=Project,Value=workflow-recorder},{Key=Environment,Value=prod},{Key=pii,Value=true},{Key=owner,Value=lawdie-dev-admin},{Key=purpose,Value=workflow-screen-recording}]'

echo "==> 2. Provisioning DynamoDB table: ${TABLE} (${REGION})"
if ! aws dynamodb describe-table --table-name "${TABLE}" --region "${REGION}" >/dev/null 2>&1; then
  aws dynamodb create-table \
    --table-name "${TABLE}" \
    --region "${REGION}" \
    --attribute-definitions AttributeName=PK,AttributeType=S AttributeName=SK,AttributeType=S \
    --key-schema AttributeName=PK,KeyType=HASH AttributeName=SK,KeyType=RANGE \
    --billing-mode PAY_PER_REQUEST \
    --sse-specification Enabled=true,SSEType=KMS \
    --tags Key=Project,Value=workflow-recorder Key=Environment,Value=prod Key=pii,Value=true Key=app,Value=workflow-recorder
  aws dynamodb wait table-exists --table-name "${TABLE}" --region "${REGION}"
else
  TABLE_ARN="arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${TABLE}"
  aws dynamodb tag-resource \
    --resource-arn "${TABLE_ARN}" \
    --region "${REGION}" \
    --tags Key=Project,Value=workflow-recorder Key=Environment,Value=prod Key=pii,Value=true Key=app,Value=workflow-recorder
fi

aws dynamodb update-continuous-backups \
  --table-name "${TABLE}" \
  --region "${REGION}" \
  --point-in-time-recovery-specification PointInTimeRecoveryEnabled=true >/dev/null

TTL_STATUS="$(aws dynamodb describe-time-to-live --table-name "${TABLE}" --region "${REGION}" --query 'TimeToLiveDescription.TimeToLiveStatus' --output text)"
if [[ "${TTL_STATUS}" != "ENABLED" && "${TTL_STATUS}" != "ENABLING" ]]; then
  aws dynamodb update-time-to-live \
    --table-name "${TABLE}" \
    --region "${REGION}" \
    --time-to-live-specification Enabled=true,AttributeName=expiresAt >/dev/null
fi

echo "==> 3. Provisioning SQS DLQ & Jobs Queue (${REGION})"
DLQ_URL="$(aws sqs create-queue \
  --queue-name "${DLQ_NAME}" \
  --region "${REGION}" \
  --attributes '{"MessageRetentionPeriod":"1209600","SqsManagedSseEnabled":"true"}' \
  --tags Project=workflow-recorder,Environment=prod \
  --query QueueUrl --output text)"

DLQ_ARN="$(aws sqs get-queue-attributes \
  --queue-url "${DLQ_URL}" \
  --region "${REGION}" \
  --attribute-names QueueArn \
  --query 'Attributes.QueueArn' --output text)"

REDRIVE_POLICY="{\"deadLetterTargetArn\":\"${DLQ_ARN}\",\"maxReceiveCount\":\"3\"}"
JOBS_ATTRS="$(python3 -c 'import json,sys; print(json.dumps({"VisibilityTimeout":"120","SqsManagedSseEnabled":"true","RedrivePolicy":sys.argv[1]}))' "${REDRIVE_POLICY}")"

JOBS_URL="$(aws sqs create-queue \
  --queue-name "${QUEUE_NAME}" \
  --region "${REGION}" \
  --attributes "${JOBS_ATTRS}" \
  --tags Project=workflow-recorder,Environment=prod \
  --query QueueUrl --output text)"

echo "    Jobs Queue URL: ${JOBS_URL}"

echo "==> 4. Provisioning CloudWatch SQS Alarms (${REGION})"
aws cloudwatch put-metric-alarm \
  --region "${REGION}" \
  --alarm-name "lawdie-workflow-recordings-age-high" \
  --alarm-description "Oldest message age high in lawdie-workflow-recordings-jobs" \
  --namespace "AWS/SQS" \
  --metric-name "ApproximateAgeOfOldestMessage" \
  --dimensions Name=QueueName,Value="${QUEUE_NAME}" \
  --statistic Maximum \
  --period 60 \
  --evaluation-periods 3 \
  --threshold 300 \
  --comparison-operator GreaterThanThreshold \
  --treat-missing-data notBreaching \
  --tags Key=Project,Value=workflow-recorder Key=Environment,Value=prod

aws cloudwatch put-metric-alarm \
  --region "${REGION}" \
  --alarm-name "lawdie-workflow-recordings-dlq-age-high" \
  --alarm-description "Messages landed in lawdie-workflow-recordings-dlq" \
  --namespace "AWS/SQS" \
  --metric-name "ApproximateNumberOfMessagesVisible" \
  --dimensions Name=QueueName,Value="${DLQ_NAME}" \
  --statistic Maximum \
  --period 60 \
  --evaluation-periods 1 \
  --threshold 0 \
  --comparison-operator GreaterThanThreshold \
  --treat-missing-data notBreaching \
  --tags Key=Project,Value=workflow-recorder Key=Environment,Value=prod

ensure_iam_policy_and_role() {
  local role_name="$1"
  local policy_template="$2"
  local description="$3"
  local policy_file
  policy_file="$(render_policy "${policy_template}")"
  local trust_file
  trust_file="$(render_policy "${POLICIES_DIR}/abac-trust-policy.json")"
  local policy_arn="arn:aws:iam::${ACCOUNT_ID}:policy/${role_name}"

  if ! aws iam get-policy --policy-arn "${policy_arn}" >/dev/null 2>&1; then
    aws iam create-policy \
      --policy-name "${role_name}" \
      --policy-document "file://${policy_file}" \
      --description "${description}" \
      --tags Key=Project,Value=workflow-recorder Key=Environment,Value=prod >/dev/null
  else
    # Keep at most 4 non-default versions before creating a new default
    local old_ver
    old_ver="$(aws iam list-policy-versions --policy-arn "${policy_arn}" --query 'Versions[?!IsDefaultVersion].VersionId | [0]' --output text)"
    local count
    count="$(aws iam list-policy-versions --policy-arn "${policy_arn}" --query 'length(Versions)' --output text)"
    if [[ "${count}" -ge 5 && "${old_ver}" != "None" && -n "${old_ver}" ]]; then
      aws iam delete-policy-version --policy-arn "${policy_arn}" --version-id "${old_ver}"
    fi
    aws iam create-policy-version \
      --policy-arn "${policy_arn}" \
      --policy-document "file://${policy_file}" \
      --set-as-default >/dev/null
  fi

  if ! aws iam get-role --role-name "${role_name}" >/dev/null 2>&1; then
    aws iam create-role \
      --role-name "${role_name}" \
      --assume-role-policy-document "file://${trust_file}" \
      --description "${description}" \
      --tags Key=Project,Value=workflow-recorder Key=Environment,Value=prod >/dev/null
  else
    aws iam update-assume-role-policy \
      --role-name "${role_name}" \
      --policy-document "file://${trust_file}"
    aws iam tag-role \
      --role-name "${role_name}" \
      --tags Key=Project,Value=workflow-recorder Key=Environment,Value=prod
  fi

  aws iam attach-role-policy --role-name "${role_name}" --policy-arn "${policy_arn}"
}

echo "==> 5. Provisioning ABAC IAM Roles & Policies"
ensure_iam_policy_and_role \
  "${APP_ROLE}" \
  "${POLICIES_DIR}/app-role-policy.json" \
  "ABAC app role for workflow-recorder scoped by STS tenantId and userId session tags"

ensure_iam_policy_and_role \
  "${WORKER_ROLE}" \
  "${POLICIES_DIR}/worker-role-policy.json" \
  "ABAC worker role for workflow-recorder scoped by STS tenantId and userId session tags"

echo "==> 6. Provisioning AWS Resource Group: ${RESOURCE_GROUP} (${REGION})"
RG_QUERY='{"Type":"TAG_FILTERS_1_0","Query":"{\"ResourceTypeFilters\":[\"AWS::AllSupported\"],\"TagFilters\":[{\"Key\":\"Project\",\"Values\":[\"workflow-recorder\"]}]}"}'
if ! aws resource-groups get-group --group "${RESOURCE_GROUP}" --region "${REGION}" >/dev/null 2>&1; then
  aws resource-groups create-group \
    --name "${RESOURCE_GROUP}" \
    --description "Isolated resources for Lawdie workflow screen recorder" \
    --resource-query "${RG_QUERY}" \
    --region "${REGION}" \
    --tags Project=workflow-recorder,Environment=prod >/dev/null
else
  aws resource-groups update-group-query \
    --group "${RESOURCE_GROUP}" \
    --resource-query "${RG_QUERY}" \
    --region "${REGION}" >/dev/null
fi

echo "==> 7. Writing SSM Parameter Store config (${SSM_PREFIX}/* in ${REGION})"
put_ssm() {
  local name="$1"
  local value="$2"
  local full_name="${SSM_PREFIX}/${name}"
  aws ssm put-parameter \
    --region "${REGION}" \
    --name "${full_name}" \
    --value "${value}" \
    --type "String" \
    --overwrite >/dev/null
  aws ssm add-tags-to-resource \
    --region "${REGION}" \
    --resource-type "Parameter" \
    --resource-id "${full_name}" \
    --tags Key=Project,Value=workflow-recorder Key=Environment,Value=prod
}

put_ssm "AWS_REGION" "${REGION}"
put_ssm "RECORDINGS_BUCKET" "${BUCKET}"
put_ssm "RECORDINGS_TABLE" "${TABLE}"
put_ssm "JOBS_QUEUE_URL" "${JOBS_URL}"
put_ssm "APP_ROLE_ARN" "arn:aws:iam::${ACCOUNT_ID}:role/${APP_ROLE}"
put_ssm "WORKER_ROLE_ARN" "arn:aws:iam::${ACCOUNT_ID}:role/${WORKER_ROLE}"
put_ssm "VERTEX_LOCATION" "us-central1"
put_ssm "VERTEX_MODEL" "gemini-2.5-flash"

echo "==> Provisioning complete."
