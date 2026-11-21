#!/usr/bin/env bash
set -euo pipefail

echo "=========================================================="
echo " Starting Isolated PCAP Testing Suite (Port 8050)        "
echo "=========================================================="

CONTAINER_NAME="palantir-pcap-test-suite"

# Remove old container if running
docker rm -f "$CONTAINER_NAME" 2>/dev/null || true

# Run using the palantir backend image with full network and volume mounts
docker run -d \
  --name "$CONTAINER_NAME" \
  --network palantir_default \
  -p 8050:8050 \
  -v /home/ma542005/PALANTIR/backend:/app:ro \
  -v /home/ma542005/PALANTIR/pcap_testing_app:/test_app:ro \
  -v palantir_evidence_data:/var/lib/palantir-evidence:rw \
  -v /tmp/pcap_testing:/tmp/pcap_testing:rw \
  -e DATABASE_URL="postgresql+asyncpg://palantir:palantir@postgres:5432/palantir" \
  -e SYNC_DATABASE_URL="postgresql+psycopg://palantir:palantir@postgres:5432/palantir" \
  -e REDIS_URL="redis://redis:6379/0" \
  -e PYTHONPATH="/app:/test_app" \
  abdullahahmadfarooqi/palantir-backend:latest \
  python3 -m uvicorn main:app --app-dir /test_app --host 0.0.0.0 --port 8050

echo ""
echo "PCAP Testing Suite running on http://localhost:8050"
echo "Check logs with: docker logs -f $CONTAINER_NAME"
