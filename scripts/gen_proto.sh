#!/usr/bin/env bash
# gen_proto.sh — Regenera los bindings gRPC/Protobuf del crate shared
# Requiere: protoc 3.x instalado en PATH
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PROTO="$ROOT/crates/shared/src/proto/rift.proto"
OUT="$ROOT/crates/shared/src"

echo "=== Regenerando Protobuf/gRPC ==="

if ! command -v protoc &>/dev/null; then
    echo "Error: protoc no encontrado"
    echo "  Ubuntu: sudo apt-get install protobuf-compiler"
    echo "  macOS:  brew install protobuf"
    exit 1
fi

echo "  protoc version: $(protoc --version)"

# tonic-build se encarga del build.rs automáticamente,
# pero si quieres generar manualmente:
echo "  Archivos .proto: $PROTO"
echo "  Los bindings se regeneran automáticamente con 'cargo build -p shared'"
echo ""
echo "  Para forzar regeneración:"
echo "    touch $PROTO && cargo build -p shared"

echo ""
echo "=== Proto listo ==="
