#!/usr/bin/env bash
# Standalone Bank Infrastructure Controller (100% Decoupled from CryptoScan)
#
# Commands:
#   bash sandbox/run_standalone_bank.sh up       - Boot the independent Linux Bank Estate
#   bash sandbox/run_standalone_bank.sh status   - Check status of bank servers
#   bash sandbox/run_standalone_bank.sh shell <host> - Open Linux shell on a bank server
#   bash sandbox/run_standalone_bank.sh down     - Stop the bank estate
set -euo pipefail
cd "$(dirname "$0")"

COMPOSE="docker compose -f docker-compose.standalone-bank.yml"

case "${1:-up}" in
  up)
    echo "Starting Standalone Bank Infrastructure (Meridian Bank)..."
    # Stop any conflicting old sandbox containers if they are holding IP addresses
    docker rm -f $(docker ps -aq --filter "name=cryptoscan-sbx-") 2>/dev/null || true
    docker network rm sandbox_bank-lan 2>/dev/null || true
    $COMPOSE up -d --remove-orphans
    # Connect CryptoScan API to the bank network so scanners can reach 10.210.0.0/24
    docker network connect cryptoscan-sandbox-net cryptoscan-api 2>/dev/null || true
    echo
    echo "========================================================================="
    echo " Standalone Bank Infrastructure Ready (Subnet: 10.210.0.0/24)"
    echo "========================================================================="
    echo " 1. Internet Banking Portal : 10.210.0.2:443  (Host Port: 8443)"
    echo " 2. Mobile Banking API      : 10.210.0.3:443  (Host Port: 8444)"
    echo " 3. SWIFT / ISO 20022 Hub   : 10.210.0.4:443  (Host Port: 8445)"
    echo " 4. Legacy Branch Node      : 10.210.0.5:443  (Host Port: 8446)"
    echo " 5. Payment HSM Admin       : 10.210.0.6:8443 (Host Port: 9843)"
    echo " 6. PostgreSQL Core DB      : 10.210.0.7:5432 (Host Port: 55435)"
    echo " 7. Payments Bastion SSH    : 10.210.0.8:22   (Host Port: 2222)"
    echo "========================================================================="
    echo "Now you can start CryptoScan separately and manually connect to this bank."
    ;;
  status)
    $COMPOSE ps
    ;;
  shell)
    host="${2:-internet-banking}"
    container="bank-mrdn-${host}"
    docker exec -it "$container" sh
    ;;
  down)
    $COMPOSE down -v
    echo "Standalone Bank Infrastructure stopped."
    ;;
  *)
    echo "Usage: $0 [up|status|shell <host>|down]"
    exit 1
    ;;
esac
