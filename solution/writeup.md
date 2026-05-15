# CTF #28 — Android APK RE: Hardcoded Secrets — Writeup

## Challenge Summary

An Android APK named `SecureVault.apk` claims to be a secure password
manager. The flag is hardcoded in the app's string resources — a classic
developer mistake.

**Flag:** `CTF{h4rdc0d3d_s3cr3ts_4r3_n3v3r_s4f3}`

---

## APK Internals

An APK is a ZIP archive. Inside it:

| File | Purpose |
|---|---|
| `AndroidManifest.xml` | App metadata (binary AXML format) |
| `classes.dex` | Compiled Dalvik bytecode |
| `resources.arsc` | Compiled string/layout/value resources |
| `res/` | Raw assets (images, XMLs not compiled) |

`res/values/strings.xml` in source becomes **`resources.arsc`** after
compilation. All string resources live inside that binary blob.

---

## Solution Methods (easiest → most thorough)

### Method 1 — `strings` (30 seconds)

```bash
strings SecureVault.apk | grep CTF
# CTF{h4rdc0d3d_s3cr3ts_4r3_n3v3r_s4f3}
```

Because `resources.arsc` stores strings as UTF-8 inside the ZIP, the
`strings` utility extracts them directly from the APK file.

### Method 2 — Unzip + inspect `resources.arsc`

```bash
unzip SecureVault.apk resources.arsc
strings resources.arsc | grep -i flag
# flag
# CTF{h4rdc0d3d_s3cr3ts_4r3_n3v3r_s4f3}
```

### Method 3 — `apktool` (recommended for real-world work)

```bash
apktool d SecureVault.apk -o decoded/
cat decoded/res/values/strings.xml
```

Output (excerpt):
```xml
<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="app_name">SecureVault</string>
    <string name="flag">CTF{h4rdc0d3d_s3cr3ts_4r3_n3v3r_s4f3}</string>
    <string name="api_key">sk_live_9a8b7c6d5e4f3g2h1i0j_FAKE</string>
    <string name="db_password">sup3r_s3cr3t_db_p4ssw0rd!</string>
    <string name="admin_password">Adm1n@SecureVault2024</string>
    ...
</resources>
```

`apktool` reverse-engineers `resources.arsc` back into readable XML —
exposing the flag under the key `flag`, plus other hardcoded secrets
(API key, database password, admin password).

### Method 4 — `jadx` (GUI or CLI)

```bash
jadx SecureVault.apk -d jadx_out/
# or: jadx-gui SecureVault.apk
grep -r "CTF{" jadx_out/
```

`jadx` decompiles both the Java code AND the resources, reconstructing
`strings.xml` from `resources.arsc`.

---

## What Other Secrets Were Found?

The app contained multiple hardcoded credentials:

| Resource key | Value |
|---|---|
| `flag` | `CTF{h4rdc0d3d_s3cr3ts_4r3_n3v3r_s4f3}` |
| `api_key` | `sk_live_9a8b7c6d5e4f3g2h1i0j_FAKE` |
| `db_password` | `sup3r_s3cr3t_db_p4ssw0rd!` |
| `admin_password` | `Adm1n@SecureVault2024` |

This mirrors real-world findings: developers often hardcode API keys,
database credentials, and encryption keys in string resources thinking
they are "compiled away."

---

## Why Is This a Problem in Production?

- `strings.xml` values are compiled into `resources.arsc` but **not
  obfuscated** — any tool that can open a ZIP can read them.
- APKs are publicly downloadable from the Play Store.
- Automated scanners (MobSF, apkleaks, semgrep) find these in seconds.

---

## Key Tools for Android RE

| Tool | Install | Use |
|---|---|---|
| `apktool` | `apt install apktool` | Decompile APK → smali + XML |
| `jadx` | `apt install jadx` | Decompile DEX → Java + resources |
| `adb` | `apt install adb` | Device interaction |
| `strings` | built-in | Quick plaintext extraction |
| `MobSF` | docker | Automated static/dynamic analysis |
| `apkleaks` | `pip install apkleaks` | Hardcoded secret scanner |

---

## OWASP Mobile Top 10 Reference

This challenge covers **M9 – Insecure Data Storage** and touches on
**M10 – Insufficient Cryptography**: secrets stored in plaintext inside
the application bundle.
