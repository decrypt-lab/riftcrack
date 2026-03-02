#!/usr/bin/env bash
# benchmark.sh — Ejecuta todos los benchmarks de criterion y abre el informe HTML
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "=== RiftCrack — Benchmarks ==="

if ! command -v cargo &>/dev/null; then
    source "$HOME/.cargo/env"
fi

echo "[1/4] ZipCrypto + PBKDF2 cracking speed..."
cargo bench -p riftcrack-benches --bench cracking_speed 2>&1

echo ""
echo "[2/4] Checkpoint rkyv roundtrip..."
cargo bench -p riftcrack-benches --bench checkpoint_roundtrip 2>&1

echo ""
echo "[3/4] Wordlist I/O..."
cargo bench -p riftcrack-benches --bench wordlist_io 2>&1

echo ""
echo "[4/4] Informe HTML disponible en:"
REPORT="$ROOT/target/criterion"
if [ -d "$REPORT" ]; then
    echo "   file://$REPORT/report/index.html"
    # Abrir en navegador si disponible
    command -v xdg-open &>/dev/null && xdg-open "$REPORT/report/index.html" &>/dev/null || true
else
    echo "   (reporte no generado)"
fi

echo ""
echo "=== Benchmarks completados ==="
