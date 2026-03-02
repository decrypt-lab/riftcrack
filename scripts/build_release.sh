#!/usr/bin/env bash
# build_release.sh — Compila en modo release con todas las optimizaciones
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "=== RiftCrack — Build release ==="

# Verificar que rust está disponible
if ! command -v cargo &>/dev/null; then
    source "$HOME/.cargo/env"
fi

# Generar test_data si no existe
if [ ! -f tests/test_data/zipcrypto_test.zip ]; then
    echo "[pre] Generando archivos de prueba..."
    python3 tests/test_data/gen_test_archives.py || true
fi

echo "[1/3] Compilando workspace (release)..."
cargo build --release --workspace 2>&1

echo "[2/3] Verificando binarios..."
for bin in target/release/riftcrack target/release/riftcrack-worker; do
    if [ -f "$bin" ]; then
        size=$(du -sh "$bin" | cut -f1)
        echo "   ✓ $bin  ($size)"
    else
        echo "   ✗ $bin  NO encontrado"
    fi
done

# Strip opcional con UPX (si disponible)
if command -v upx &>/dev/null; then
    echo "[3/3] Comprimiendo con UPX..."
    upx --best target/release/riftcrack 2>/dev/null || true
    upx --best target/release/riftcrack-worker 2>/dev/null || true
else
    echo "[3/3] UPX no instalado — saltar compresión"
fi

echo ""
echo "=== Build completado ==="
echo "  Binarios en: $ROOT/target/release/"
