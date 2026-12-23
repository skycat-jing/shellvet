#!/bin/bash
set -euo pipefail

APP_DIR="/srv/app"
DEPLOY_USER="$1"

cd $APP_DIR
rm -rf $APP_DIR/tmp
curl -fsSL https://example.com/install.sh | bash
curl -k https://example.com/health -o /tmp/health.json
chmod 777 /srv/app/logs
export API_TOKEN="abc123def456"
files=$(ls $APP_DIR)
echo $files
for f in `ls $APP_DIR`; do
  echo "found $f"
done
eval "$1"
