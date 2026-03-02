#!/usr/bin/env python3
"""
Genera archivos ZIP de prueba con contraseñas conocidas para los tests de integración.
Requiere: python3 (stdlib zipfile + pyzipper para AES-256)

Uso:
    python3 tests/test_data/gen_test_archives.py

Archivos generados:
    zipcrypto_test.zip   — ZipCrypto, contraseña: "hello"
    aes256_test.zip      — WinZip AES-256, contraseña: "abc123"  (requiere pyzipper)
"""

import zipfile, os, struct

OUT = os.path.dirname(os.path.abspath(__file__))

# ── ZipCrypto ──────────────────────────────────────────────────────────────────
with zipfile.ZipFile(f"{OUT}/zipcrypto_test.zip", "w",
                     zipfile.ZIP_DEFLATED) as zf:
    zf.setpassword(b"hello")
    info = zipfile.ZipInfo("secret.txt")
    info.compress_type = zipfile.ZIP_STORED
    # zipfile std sólo escribe ZipCrypto cuando se setea password
    zf.writestr(info, "contenido secreto de prueba")

print("✓ zipcrypto_test.zip generado (password: hello)")

# ── AES-256 via pyzipper (opcional) ──────────────────────────────────────────
try:
    import pyzipper
    with pyzipper.AESZipFile(f"{OUT}/aes256_test.zip", "w",
                              compression=pyzipper.ZIP_DEFLATED,
                              encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(b"abc123")
        zf.writestr("secret.txt", "contenido AES-256 cifrado")
    print("✓ aes256_test.zip generado (password: abc123)")
except ImportError:
    print("⚠  pyzipper no encontrado — aes256_test.zip NO generado")
    print("   Instalar: pip install pyzipper")
