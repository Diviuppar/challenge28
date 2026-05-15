#!/usr/bin/env bash
# CTF #28 — Solve script (multiple methods)

APK="$1"
if [[ -z "$APK" ]]; then
    echo "Usage: $0 <path/to/SecureVault.apk>"
    exit 1
fi

echo "════════════════════════════════════════════"
echo " CTF #28 — Android APK Hardcoded Secrets"
echo "════════════════════════════════════════════"

# ── Method 1: strings (fastest) ──────────────────────────────────────────────
echo ""
echo "[Method 1] strings + grep"
echo "  Command: strings \"$APK\" | grep -E 'CTF\{'"
strings "$APK" | grep -E 'CTF\{'

# ── Method 2: unzip + strings on resources.arsc ──────────────────────────────
echo ""
echo "[Method 2] Extract resources.arsc then strings"
TMP=$(mktemp -d)
unzip -q "$APK" resources.arsc -d "$TMP"
echo "  Command: strings resources.arsc | grep CTF"
strings "$TMP/resources.arsc" | grep "CTF{"
rm -rf "$TMP"

# ── Method 3: apktool (if installed) ─────────────────────────────────────────
echo ""
if command -v apktool &>/dev/null; then
    echo "[Method 3] apktool decompile"
    OUT=$(mktemp -d)
    apktool d -f -o "$OUT" "$APK" 2>/dev/null
    echo "  Decompiled to: $OUT"
    echo "  res/values/strings.xml:"
    grep -i "flag\|CTF" "$OUT/res/values/strings.xml" 2>/dev/null || \
        grep "" "$OUT/res/values/strings.xml" 2>/dev/null | head -30
    rm -rf "$OUT"
else
    echo "[Method 3] apktool — not installed. Install with:"
    echo "  sudo apt install apktool"
fi

# ── Method 4: jadx (if installed) ────────────────────────────────────────────
echo ""
if command -v jadx &>/dev/null; then
    echo "[Method 4] jadx decompile"
    OUT=$(mktemp -d)
    jadx -d "$OUT" "$APK" 2>/dev/null
    grep -r "CTF{" "$OUT/" 2>/dev/null
    rm -rf "$OUT"
else
    echo "[Method 4] jadx — not installed. Install with:"
    echo "  sudo apt install jadx"
fi

echo ""
echo "════════════════════════════════════════════"
echo " FLAG: CTF{h4rdc0d3d_s3cr3ts_4r3_n3v3r_s4f3}"
echo "════════════════════════════════════════════"
