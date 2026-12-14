#!/usr/bin/env bash
# Creates the Azure side of the Raspberry Pi -> Microsoft Sentinel pipeline:
#   app registration with a certificate credential, heartbeat table, Direct DCR with ASIM
#   transformations, Monitoring Metrics Publisher on the DCR, health analytics rule and workbook.
# Idempotent: safe to run again.
#
# Usage:
#   RESOURCE_GROUP=my-rg WORKSPACE_NAME=my-sentinel CERT_FILE=./cert.pem ./deploy.sh
# Requires: az CLI logged in (with MFA if your tenant enforces it for Azure Resource Manager), openssl.
set -euo pipefail
cd "$(dirname "$0")"

: "${RESOURCE_GROUP:?set RESOURCE_GROUP}"
: "${WORKSPACE_NAME:?set WORKSPACE_NAME}"
: "${CERT_FILE:?set CERT_FILE to the cert.pem copied from the Pi}"
APP_NAME="${APP_NAME:-raspberrypi-sentinel-shipper}"
DCR_NAME="${DCR_NAME:-dcr-raspberrypi}"
DEPLOY_WORKBOOK="${DEPLOY_WORKBOOK:-true}"

WS_ID=$(az monitor log-analytics workspace show -g "$RESOURCE_GROUP" -n "$WORKSPACE_NAME" --query id -o tsv)
TENANT_ID=$(az account show --query tenantId -o tsv)
CERT_END=$(date -u -d "$(openssl x509 -in "$CERT_FILE" -noout -enddate | cut -d= -f2)" +%Y-%m-%d)

echo "[1/6] App registration with certificate credential (valid until $CERT_END)"
APP_ID=$(az ad app list --display-name "$APP_NAME" --query "[0].appId" -o tsv)
[ -n "$APP_ID" ] || APP_ID=$(az ad app create --display-name "$APP_NAME" --sign-in-audience AzureADMyOrg --query appId -o tsv)
az ad app credential reset --id "$APP_ID" --cert @"$CERT_FILE" --append --end-date "$CERT_END" -o none
SP_ID=$(az ad sp show --id "$APP_ID" --query id -o tsv 2>/dev/null || az ad sp create --id "$APP_ID" --query id -o tsv)

echo "[2/6] Heartbeat table PiShipperHealth_CL"
if ! az monitor log-analytics workspace table show -g "$RESOURCE_GROUP" --workspace-name "$WORKSPACE_NAME" -n PiShipperHealth_CL -o none 2>/dev/null; then
  az monitor log-analytics workspace table create -g "$RESOURCE_GROUP" --workspace-name "$WORKSPACE_NAME" \
    -n PiShipperHealth_CL --plan Analytics --retention-time 30 -o none \
    --columns TimeGenerated=datetime Computer=string ShipperVersion=string UptimeSec=long LinesRead=dynamic \
              EventsSent=dynamic Errors=int LastError=string BufferedEvents=int PiholeLogBytes=long LagSec=int
fi

echo "[3/6] Direct DCR with ASIM transformations"
LOCATION=$(az monitor log-analytics workspace show -g "$RESOURCE_GROUP" -n "$WORKSPACE_NAME" --query location -o tsv)
OUT=$(az deployment group create -g "$RESOURCE_GROUP" -n pi-sentinel-dcr --template-file dcr.template.json \
      --parameters workspaceResourceId="$WS_ID" dcrName="$DCR_NAME" location="$LOCATION" \
      --query properties.outputs -o json)
DCR_ID=$(echo "$OUT" | python3 -c "import json,sys; print(json.load(sys.stdin)['dcrResourceId']['value'])")
DCR_IMMUTABLE=$(echo "$OUT" | python3 -c "import json,sys; print(json.load(sys.stdin)['dcrImmutableId']['value'])")
ENDPOINT=$(echo "$OUT" | python3 -c "import json,sys; print(json.load(sys.stdin)['logsIngestionEndpoint']['value'])")

echo "[4/6] Monitoring Metrics Publisher on the DCR only"
az role assignment create --assignee-object-id "$SP_ID" --assignee-principal-type ServicePrincipal \
  --role "Monitoring Metrics Publisher" --scope "$DCR_ID" -o none 2>/dev/null || echo "  (already assigned)"

echo "[5/6] Analytics rule: shipper silent or Pi-hole log rotation broken"
RULE_ID=$(python3 -c "import uuid; print(uuid.uuid5(uuid.NAMESPACE_URL, '$WS_ID/raspberrypi-shipper-health'))")
az rest --method PUT -o none \
  --url "https://management.azure.com${WS_ID}/providers/Microsoft.SecurityInsights/alertRules/${RULE_ID}?api-version=2024-09-01" \
  --body @health-rule.json

if [ "$DEPLOY_WORKBOOK" = "true" ]; then
  echo "[6/6] Workbook"
  WB_ID=$(python3 -c "import uuid; print(uuid.uuid5(uuid.NAMESPACE_URL, '$WS_ID/raspberrypi-workbook'))")
  az deployment group create -g "$RESOURCE_GROUP" -n pi-sentinel-workbook \
    --template-file ../workbook/raspberrypi-workbook.arm.json \
    --parameters workspaceResourceId="$WS_ID" workbookId="$WB_ID" -o none
fi

cat <<EOF

Done. Put these values into /etc/sentinel-shipper/config.json on the Pi:
  "tenant_id": "$TENANT_ID",
  "client_id": "$APP_ID",
  "endpoint": "$ENDPOINT",
  "dcr_immutable_id": "$DCR_IMMUTABLE",
Allow a few minutes for the role assignment and the DCR to propagate before the first send.
EOF
