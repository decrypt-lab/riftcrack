#!/usr/bin/env bash
# deploy_node.sh — Despliega riftcrack-worker a un nodo remoto vía SSH
# Uso: bash scripts/deploy_node.sh user@host[:puerto] [--nats nats://192.168.1.10:4222]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BINARY="$ROOT/target/release/riftcrack-worker"
REMOTE="${1:-}"
NATS_URL="${2:-nats://localhost:4222}"
REMOTE_DIR="/opt/riftcrack"

if [ -z "$REMOTE" ]; then
    echo "Uso: $0 user@host [nats_url]"
    echo "Ejemplo: $0 ubuntu@10.0.0.5 nats://10.0.0.1:4222"
    exit 1
fi

if [ ! -f "$BINARY" ]; then
    echo "Error: binario no encontrado — ejecuta build_release.sh primero"
    exit 1
fi

echo "=== Deploy de riftcrack-worker → $REMOTE ==="

echo "[1/3] Copiando binario..."
ssh "$REMOTE" "mkdir -p $REMOTE_DIR"
scp "$BINARY" "$REMOTE:$REMOTE_DIR/riftcrack-worker"

echo "[2/3] Configurando permisos..."
ssh "$REMOTE" "chmod +x $REMOTE_DIR/riftcrack-worker"

echo "[3/3] Iniciando worker en background..."
ssh "$REMOTE" "
    pkill -f riftcrack-worker 2>/dev/null || true
    nohup $REMOTE_DIR/riftcrack-worker \
        --nats $NATS_URL \
        --listen 0.0.0.0:7788 \
        > $REMOTE_DIR/worker.log 2>&1 &
    echo 'Worker iniciado (PID: '\"'\$!'\"')'
"

echo ""
echo "=== Deploy completado ==="
echo "  Logs: ssh $REMOTE 'tail -f $REMOTE_DIR/worker.log'"
