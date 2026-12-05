#!/usr/bin/env bash
set -euo pipefail

REGION="${AWS_REGION:-us-east-2}"
ACCOUNT_ID="${AWS_ACCOUNT_ID:-$(aws sts get-caller-identity --query Account --output text)}"
QUEUE_NAME="lawdie-workflow-recordings-jobs"
SSM_PREFIX="/workflow-recorder/prod/backend"

API_ROLE="lawdie-workflow-recordings-api-lambda"
WORKER_ROLE="lawdie-workflow-recordings-worker-lambda"
API_FN="lawdie-workflow-recordings-api"
WORKER_FN="lawdie-workflow-recordings-worker"
APIGW_NAME="lawdie-workflow-recordings-api"
CUSTOM_DOMAIN="${CUSTOM_DOMAIN:-workflow.lawdie.ai}"
HOSTED_ZONE_NAME="${HOSTED_ZONE_NAME:-lawdie.ai.}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
POLICIES_DIR="${SCRIPT_DIR}/policies"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

render_policy() {
  local src="$1"
  local dst="${WORK_DIR}/$(basename "${src}")"
  sed "s/\${AWS_ACCOUNT_ID}/${ACCOUNT_ID}/g" "${src}" > "${dst}"
  echo "${dst}"
}

echo "==> Verifying AWS identity (account=${ACCOUNT_ID}, region=${REGION})"
if [[ -z "${ACCOUNT_ID}" ]]; then
  echo "ERROR: Unable to resolve AWS account ID" >&2
  exit 1
fi

echo "==> 1. Ensuring SSM parameters for desktop login & URL (${SSM_PREFIX}/*)"
put_ssm_string() {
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

put_ssm_string "CLERK_PUBLISHABLE_KEY" "${CLERK_PUBLISHABLE_KEY:-pk_live_Y2xlcmsubGF3ZGllLmFpJA}"
put_ssm_string "PUBLIC_BASE_URL" "https://${CUSTOM_DOMAIN}"

SIGNING_PARAM="${SSM_PREFIX}/DESKTOP_TOKEN_SIGNING_SECRET"
if ! aws ssm get-parameter --region "${REGION}" --name "${SIGNING_PARAM}" >/dev/null 2>&1; then
  GENERATED_SECRET="$(openssl rand -hex 32)"
  aws ssm put-parameter \
    --region "${REGION}" \
    --name "${SIGNING_PARAM}" \
    --value "${GENERATED_SECRET}" \
    --type "SecureString" >/dev/null
  unset GENERATED_SECRET
fi
aws ssm add-tags-to-resource \
  --region "${REGION}" \
  --resource-type "Parameter" \
  --resource-id "${SIGNING_PARAM}" \
  --tags Key=Project,Value=workflow-recorder Key=Environment,Value=prod

echo "==> 2. Updating SQS queue VisibilityTimeout (${QUEUE_NAME})"
JOBS_URL="$(aws sqs get-queue-url --queue-name "${QUEUE_NAME}" --region "${REGION}" --query QueueUrl --output text)"
JOBS_ARN="$(aws sqs get-queue-attributes --queue-url "${JOBS_URL}" --region "${REGION}" --attribute-names QueueArn --query 'Attributes.QueueArn' --output text)"
aws sqs set-queue-attributes \
  --queue-url "${JOBS_URL}" \
  --region "${REGION}" \
  --attributes VisibilityTimeout=180

echo "==> 3. Building @lawdie/shared and bundling Lambda artifacts"
npm --prefix "${REPO_ROOT}" run build --workspace=@lawdie/shared >/dev/null

ESBUILD="${REPO_ROOT}/node_modules/.bin/esbuild"
BANNER_JS="import { createRequire as __createRequire } from 'module'; const require = __createRequire(import.meta.url);"

API_BUILD_DIR="${WORK_DIR}/api-build"
mkdir -p "${API_BUILD_DIR}"
"${ESBUILD}" "${REPO_ROOT}/packages/backend/src/lambda/apiHandler.ts" \
  --bundle \
  --platform=node \
  --format=esm \
  --target=node22 \
  --outfile="${API_BUILD_DIR}/index.mjs" \
  --banner:js="${BANNER_JS}"

if grep -q "sharp-linux" "${API_BUILD_DIR}/index.mjs"; then
  echo "ERROR: API bundle unexpectedly references sharp native bindings" >&2
  exit 1
fi
(cd "${API_BUILD_DIR}" && zip -qr "${WORK_DIR}/api.zip" .)
echo "    api.zip size: $(du -h "${WORK_DIR}/api.zip" | awk '{print $1}')"

WORKER_BUILD_DIR="${WORK_DIR}/worker-build"
mkdir -p "${WORKER_BUILD_DIR}"
"${ESBUILD}" "${REPO_ROOT}/packages/backend/src/lambda/workerHandler.ts" \
  --bundle \
  --platform=node \
  --format=esm \
  --target=node22 \
  --external:sharp \
  --outfile="${WORKER_BUILD_DIR}/index.mjs" \
  --banner:js="${BANNER_JS}"

cat > "${WORKER_BUILD_DIR}/package.json" <<'EOF'
{
  "name": "lawdie-workflow-worker",
  "private": true,
  "type": "module"
}
EOF

npm --prefix "${WORKER_BUILD_DIR}" install --no-save --os=linux --cpu=arm64 --libc=glibc sharp@0.33.5 >/dev/null
if [[ ! -d "${WORKER_BUILD_DIR}/node_modules/@img/sharp-linux-arm64" ]]; then
  echo "ERROR: Linux arm64 sharp prebuilt binary missing in worker build" >&2
  exit 1
fi
(cd "${WORKER_BUILD_DIR}" && zip -qr "${WORK_DIR}/worker.zip" .)
echo "    worker.zip size: $(du -h "${WORK_DIR}/worker.zip" | awk '{print $1}')"

ensure_lambda_role() {
  local role_name="$1"
  local policy_template="$2"
  local description="$3"
  local policy_file
  policy_file="$(render_policy "${policy_template}")"
  local trust_file
  trust_file="$(render_policy "${POLICIES_DIR}/lambda-trust-policy.json")"
  local policy_arn="arn:aws:iam::${ACCOUNT_ID}:policy/${role_name}"
  local created_new=0

  if ! aws iam get-policy --policy-arn "${policy_arn}" >/dev/null 2>&1; then
    aws iam create-policy \
      --policy-name "${role_name}" \
      --policy-document "file://${policy_file}" \
      --description "${description}" \
      --tags Key=Project,Value=workflow-recorder Key=Environment,Value=prod >/dev/null
  else
    local old_ver count
    old_ver="$(aws iam list-policy-versions --policy-arn "${policy_arn}" --query 'Versions[?!IsDefaultVersion].VersionId | [0]' --output text)"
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
    created_new=1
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
  if [[ "${created_new}" -eq 1 ]]; then
    sleep 10
  fi
}

echo "==> 4. Provisioning Lambda execution IAM roles"
ensure_lambda_role "${API_ROLE}" "${POLICIES_DIR}/api-lambda-policy.json" "Least-privilege execution role for lawdie-workflow-recordings API Lambda"
ensure_lambda_role "${WORKER_ROLE}" "${POLICIES_DIR}/worker-lambda-policy.json" "Least-privilege execution role for lawdie-workflow-recordings Worker Lambda"

API_ROLE_ARN="arn:aws:iam::${ACCOUNT_ID}:role/${API_ROLE}"
WORKER_ROLE_ARN="arn:aws:iam::${ACCOUNT_ID}:role/${WORKER_ROLE}"

ensure_lambda_fn() {
  local fn_name="$1"
  local role_arn="$2"
  local zip_path="$3"
  local memory_mb="$4"
  local timeout_s="$5"
  local env_json="$6"
  local fn_arn

  if ! aws lambda get-function --function-name "${fn_name}" --region "${REGION}" >/dev/null 2>&1; then
    aws lambda create-function \
      --region "${REGION}" \
      --function-name "${fn_name}" \
      --runtime nodejs22.x \
      --architectures arm64 \
      --role "${role_arn}" \
      --handler index.handler \
      --memory-size "${memory_mb}" \
      --timeout "${timeout_s}" \
      --zip-file "fileb://${zip_path}" \
      --environment "${env_json}" \
      --tags Project=workflow-recorder,Environment=prod >/dev/null
    aws lambda wait function-active-v2 --function-name "${fn_name}" --region "${REGION}"
  else
    aws lambda update-function-code \
      --region "${REGION}" \
      --function-name "${fn_name}" \
      --zip-file "fileb://${zip_path}" >/dev/null
    aws lambda wait function-updated-v2 --function-name "${fn_name}" --region "${REGION}"
    aws lambda update-function-configuration \
      --region "${REGION}" \
      --function-name "${fn_name}" \
      --role "${role_arn}" \
      --runtime nodejs22.x \
      --handler index.handler \
      --memory-size "${memory_mb}" \
      --timeout "${timeout_s}" \
      --environment "${env_json}" >/dev/null
    aws lambda wait function-updated-v2 --function-name "${fn_name}" --region "${REGION}"
    fn_arn="$(aws lambda get-function --function-name "${fn_name}" --region "${REGION}" --query Configuration.FunctionArn --output text)"
    aws lambda tag-resource \
      --region "${REGION}" \
      --resource "${fn_arn}" \
      --tags Project=workflow-recorder,Environment=prod
  fi
}

echo "==> 5. Deploying Lambda functions (${API_FN}, ${WORKER_FN})"
API_ENV_JSON="Variables={NODE_ENV=production,LOAD_SSM=1,STORAGE_MODE=aws,AUTH_MODE=clerk,DETECTOR_MODE=vertex,INLINE_PIPELINE=0,SSM_PREFIX=${SSM_PREFIX}}"
WORKER_ENV_JSON="Variables={NODE_ENV=production,LOAD_SSM=1,STORAGE_MODE=aws,AUTH_MODE=clerk,DETECTOR_MODE=vertex,SSM_PREFIX=${SSM_PREFIX}}"

ensure_lambda_fn "${API_FN}" "${API_ROLE_ARN}" "${WORK_DIR}/api.zip" 512 29 "${API_ENV_JSON}"
ensure_lambda_fn "${WORKER_FN}" "${WORKER_ROLE_ARN}" "${WORK_DIR}/worker.zip" 1024 90 "${WORKER_ENV_JSON}"

API_FN_ARN="$(aws lambda get-function --function-name "${API_FN}" --region "${REGION}" --query Configuration.FunctionArn --output text)"

echo "==> 6. Configuring SQS Event Source Mapping -> ${WORKER_FN}"
ESM_UUID="$(aws lambda list-event-source-mappings \
  --region "${REGION}" \
  --function-name "${WORKER_FN}" \
  --event-source-arn "${JOBS_ARN}" \
  --query 'EventSourceMappings[0].UUID' \
  --output text)"

if [[ -z "${ESM_UUID}" || "${ESM_UUID}" == "None" ]]; then
  aws lambda create-event-source-mapping \
    --region "${REGION}" \
    --function-name "${WORKER_FN}" \
    --event-source-arn "${JOBS_ARN}" \
    --batch-size 1 \
    --function-response-types ReportBatchItemFailures \
    --scaling-config MaximumConcurrency=10 \
    --tags Project=workflow-recorder,Environment=prod >/dev/null
else
  aws lambda update-event-source-mapping \
    --region "${REGION}" \
    --uuid "${ESM_UUID}" \
    --batch-size 1 \
    --function-response-types ReportBatchItemFailures \
    --scaling-config MaximumConcurrency=10 >/dev/null
fi

echo "==> 7. Provisioning API Gateway HTTP API v2 (${APIGW_NAME})"
API_ID="$(aws apigatewayv2 get-apis \
  --region "${REGION}" \
  --query "Items[?Name=='${APIGW_NAME}'].ApiId | [0]" \
  --output text)"

if [[ -z "${API_ID}" || "${API_ID}" == "None" ]]; then
  API_ID="$(aws apigatewayv2 create-api \
    --region "${REGION}" \
    --name "${APIGW_NAME}" \
    --protocol-type HTTP \
    --tags Project=workflow-recorder,Environment=prod \
    --query ApiId --output text)"
fi

INTEGRATION_ID="$(aws apigatewayv2 get-integrations \
  --region "${REGION}" \
  --api-id "${API_ID}" \
  --query 'Items[0].IntegrationId' \
  --output text)"

if [[ -z "${INTEGRATION_ID}" || "${INTEGRATION_ID}" == "None" ]]; then
  INTEGRATION_ID="$(aws apigatewayv2 create-integration \
    --region "${REGION}" \
    --api-id "${API_ID}" \
    --integration-type AWS_PROXY \
    --integration-uri "${API_FN_ARN}" \
    --payload-format-version 2.0 \
    --query IntegrationId --output text)"
else
  aws apigatewayv2 update-integration \
    --region "${REGION}" \
    --api-id "${API_ID}" \
    --integration-id "${INTEGRATION_ID}" \
    --integration-uri "${API_FN_ARN}" \
    --payload-format-version 2.0 >/dev/null
fi

ROUTE_ID="$(aws apigatewayv2 get-routes \
  --region "${REGION}" \
  --api-id "${API_ID}" \
  --query "Items[?RouteKey=='\$default'].RouteId | [0]" \
  --output text)"

if [[ -z "${ROUTE_ID}" || "${ROUTE_ID}" == "None" ]]; then
  aws apigatewayv2 create-route \
    --region "${REGION}" \
    --api-id "${API_ID}" \
    --route-key '$default' \
    --target "integrations/${INTEGRATION_ID}" >/dev/null
else
  aws apigatewayv2 update-route \
    --region "${REGION}" \
    --api-id "${API_ID}" \
    --route-id "${ROUTE_ID}" \
    --target "integrations/${INTEGRATION_ID}" >/dev/null
fi

if ! aws apigatewayv2 get-stage --region "${REGION}" --api-id "${API_ID}" --stage-name '$default' >/dev/null 2>&1; then
  aws apigatewayv2 create-stage \
    --region "${REGION}" \
    --api-id "${API_ID}" \
    --stage-name '$default' \
    --auto-deploy \
    --tags Project=workflow-recorder,Environment=prod >/dev/null
else
  aws apigatewayv2 update-stage \
    --region "${REGION}" \
    --api-id "${API_ID}" \
    --stage-name '$default' \
    --auto-deploy >/dev/null
fi

if ! aws lambda get-policy --function-name "${API_FN}" --region "${REGION}" 2>/dev/null | grep -q "apigateway-invoke-default"; then
  aws lambda add-permission \
    --region "${REGION}" \
    --function-name "${API_FN}" \
    --statement-id "apigateway-invoke-default" \
    --action "lambda:InvokeFunction" \
    --principal "apigateway.amazonaws.com" \
    --source-arn "arn:aws:execute-api:${REGION}:${ACCOUNT_ID}:${API_ID}/*/*" >/dev/null
fi

echo "==> 8. Provisioning ACM cert + Custom Domain (${CUSTOM_DOMAIN}) + Route53 DNS"
ZONE_ID="$(aws route53 list-hosted-zones-by-name --dns-name "${HOSTED_ZONE_NAME}" --query 'HostedZones[0].Id' --output text)"
ZONE_ID="${ZONE_ID#/hostedzone/}"
if [[ -z "${ZONE_ID}" || "${ZONE_ID}" == "None" ]]; then
  echo "ERROR: Hosted zone ${HOSTED_ZONE_NAME} not found" >&2
  exit 1
fi

CERT_ARN="$(aws acm list-certificates \
  --region "${REGION}" \
  --query "CertificateSummaryList[?DomainName=='${CUSTOM_DOMAIN}'].CertificateArn | [0]" \
  --output text)"

if [[ -z "${CERT_ARN}" || "${CERT_ARN}" == "None" ]]; then
  CERT_ARN="$(aws acm request-certificate \
    --region "${REGION}" \
    --domain-name "${CUSTOM_DOMAIN}" \
    --validation-method DNS \
    --tags Key=Project,Value=workflow-recorder Key=Environment,Value=prod \
    --query CertificateArn --output text)"
fi

CERT_STATUS="$(aws acm describe-certificate --region "${REGION}" --certificate-arn "${CERT_ARN}" --query 'Certificate.Status' --output text)"
if [[ "${CERT_STATUS}" != "ISSUED" ]]; then
  for _ in $(seq 1 12); do
    RR_NAME="$(aws acm describe-certificate --region "${REGION}" --certificate-arn "${CERT_ARN}" --query 'Certificate.DomainValidationOptions[0].ResourceRecord.Name' --output text)"
    RR_VAL="$(aws acm describe-certificate --region "${REGION}" --certificate-arn "${CERT_ARN}" --query 'Certificate.DomainValidationOptions[0].ResourceRecord.Value' --output text)"
    if [[ "${RR_NAME}" != "None" && -n "${RR_NAME}" ]]; then
      break
    fi
    sleep 2
  done

  cat > "${WORK_DIR}/acm-change.json" <<EOF
{
  "Changes": [{
    "Action": "UPSERT",
    "ResourceRecordSet": {
      "Name": "${RR_NAME}",
      "Type": "CNAME",
      "TTL": 60,
      "ResourceRecords": [{"Value": "${RR_VAL}"}]
    }
  }]
}
EOF
  aws route53 change-resource-record-sets --hosted-zone-id "${ZONE_ID}" --change-batch "file://${WORK_DIR}/acm-change.json" >/dev/null
  echo "    Waiting for ACM certificate validation (${CERT_ARN})..."
  aws acm wait certificate-validated --region "${REGION}" --certificate-arn "${CERT_ARN}"
fi

if ! aws apigatewayv2 get-domain-name --region "${REGION}" --domain-name "${CUSTOM_DOMAIN}" >/dev/null 2>&1; then
  aws apigatewayv2 create-domain-name \
    --region "${REGION}" \
    --domain-name "${CUSTOM_DOMAIN}" \
    --domain-name-configurations "CertificateArn=${CERT_ARN},EndpointType=REGIONAL,SecurityPolicy=TLS_1_2" \
    --tags Project=workflow-recorder,Environment=prod >/dev/null
fi

EXISTING_MAPPING_ID="$(aws apigatewayv2 get-api-mappings \
  --region "${REGION}" \
  --domain-name "${CUSTOM_DOMAIN}" \
  --query "Items[?ApiId=='${API_ID}'].ApiMappingId | [0]" \
  --output text)"

if [[ -z "${EXISTING_MAPPING_ID}" || "${EXISTING_MAPPING_ID}" == "None" ]]; then
  aws apigatewayv2 create-api-mapping \
    --region "${REGION}" \
    --domain-name "${CUSTOM_DOMAIN}" \
    --api-id "${API_ID}" \
    --stage '$default' >/dev/null
fi

TARGET_DOMAIN="$(aws apigatewayv2 get-domain-name --region "${REGION}" --domain-name "${CUSTOM_DOMAIN}" --query 'DomainNameConfigurations[0].ApiGatewayDomainName' --output text)"
TARGET_ZONE="$(aws apigatewayv2 get-domain-name --region "${REGION}" --domain-name "${CUSTOM_DOMAIN}" --query 'DomainNameConfigurations[0].HostedZoneId' --output text)"

cat > "${WORK_DIR}/dns-alias.json" <<EOF
{
  "Changes": [{
    "Action": "UPSERT",
    "ResourceRecordSet": {
      "Name": "${CUSTOM_DOMAIN}",
      "Type": "A",
      "AliasTarget": {
        "HostedZoneId": "${TARGET_ZONE}",
        "DNSName": "${TARGET_DOMAIN}",
        "EvaluateTargetHealth": false
      }
    }
  }]
}
EOF
aws route53 change-resource-record-sets --hosted-zone-id "${ZONE_ID}" --change-batch "file://${WORK_DIR}/dns-alias.json" >/dev/null

echo "==> Deploy complete! Endpoint: https://${CUSTOM_DOMAIN}"
