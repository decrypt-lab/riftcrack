#!/usr/bin/env bash
# setup_env.sh — Instala dependencias del sistema para RiftCrack
# Probado en Ubuntu 22.04 / 24.04
set -euo pipefail

NATS_VERSION="2.10.14"
NATS_URL="https://github.com/nats-io/nats-server/releases/download/v${NATS_VERSION}/nats-server-v${NATS_VERSION}-linux-amd64.zip"

echo "=== RiftCrack — Setup de entorno ==="

# ── Dependencias del sistema ──────────────────────────────────────────────────
echo "[1/5] Actualizando paquetes base..."
sudo apt-get update -q
sudo apt-get install -y -q \
    build-essential curl git pkg-config \
    libssl-dev clang unzip wget python3-pip

# ── Rust toolchain ────────────────────────────────────────────────────────────
echo "[2/5] Instalando Rust stable..."
if ! command -v rustup &>/dev/null; then
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable
    source "$HOME/.cargo/env"
fi
rustup target add x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu 2>/dev/null || true

# ── NATS Server ───────────────────────────────────────────────────────────────
echo "[3/5] Instalando NATS server v${NATS_VERSION}..."
if ! command -v nats-server &>/dev/null; then
    tmp=$(mktemp -d)
    wget -qO "$tmp/nats.zip" "$NATS_URL"
    unzip -qo "$tmp/nats.zip" -d "$tmp"
    sudo install -m 0755 "$tmp/nats-server-v${NATS_VERSION}-linux-amd64/nats-server" /usr/local/bin/nats-server
    rm -rf "$tmp"
    echo "   nats-server instalado en /usr/local/bin/nats-server"
else
    echo "   nats-server ya disponible: $(nats-server --version)"
fi

# ── OpenCL ICD ───────────────────────────────────────────────────────────────
echo "[4/5] Instalando OpenCL ICD loader (opcional)..."
sudo apt-get install -y -q ocl-icd-opencl-dev opencl-headers || true

# ── Python helpers (gen test archives) ───────────────────────────────────────
echo "[5/5] Instalando dependencias Python opcionales..."
pip3 install --quiet pyzipper || true

echo ""
echo "=== Setup completado ==="
echo "  Iniciar NATS: nats-server -js &"
echo "  Compilar:     cd riftcrack && bash scripts/build_release.sh"
