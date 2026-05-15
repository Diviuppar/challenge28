#!/usr/bin/env python3
"""
CTF Challenge #28 – Android APK RE: Hardcoded Secrets
Builds a fully parseable Android APK (AXML + resources.arsc + DEX) from scratch.
"""

import struct, hashlib, zipfile, os
from pathlib import Path

# ─────────────────────────────────────────────────────────────────────────────
# Challenge config
# ─────────────────────────────────────────────────────────────────────────────
PKG_NAME   = "com.ctf.securevault"
APP_LABEL  = "SecureVault"
FLAG       = "CTF{h4rdc0d3d_s3cr3ts_4r3_n3v3r_s4f3}"
API_KEY    = "sk_live_9a8b7c6d5e4f3g2h1i0j_FAKE"
DB_PASS    = "sup3r_s3cr3t_db_p4ssw0rd!"
ADMIN_PASS = "Adm1n@SecureVault2024"
HINT       = "The vault holds many secrets. Look carefully."

# ─────────────────────────────────────────────────────────────────────────────
# Low-level helpers
# ─────────────────────────────────────────────────────────────────────────────

def pad4(b: bytes) -> bytes:
    r = len(b) % 4
    return b + b'\x00' * ((4 - r) % 4)

def uleb128(n: int) -> bytes:
    out = []
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            byte |= 0x80
        out.append(byte)
        if not n:
            break
    return bytes(out)

# ─────────────────────────────────────────────────────────────────────────────
# ResStringPool builder (used in both AXML and resources.arsc)
# ─────────────────────────────────────────────────────────────────────────────

def build_string_pool(strings: list, chunk_type: int = 0x0001) -> bytes:
    """Build a ResStringPool chunk (UTF-8 encoding)."""
    offsets = []
    sdata = b''
    for s in strings:
        offsets.append(len(sdata))
        enc = s.encode('utf-8')
        sdata += uleb128(len(s)) + uleb128(len(enc)) + enc + b'\x00'
    sdata = pad4(sdata)

    hdr_sz     = 0x1C
    str_start  = hdr_sz + len(offsets) * 4
    total_sz   = str_start + len(sdata)
    flags      = 0x100  # UTF8_FLAG

    chunk  = struct.pack('<HHI', chunk_type, hdr_sz, total_sz)
    chunk += struct.pack('<IIIII', len(strings), 0, flags, str_start, 0)
    for o in offsets:
        chunk += struct.pack('<I', o)
    chunk += sdata
    return chunk

# ─────────────────────────────────────────────────────────────────────────────
# Minimal DEX builder (0 classes – just header + map list)
# ─────────────────────────────────────────────────────────────────────────────

def build_dex() -> bytes:
    """Build a minimal valid DEX file with 0 classes."""
    # Map list at offset 0x70 (immediately after header)
    map_data  = struct.pack('<I', 2)                          # 2 map entries
    map_data += struct.pack('<HHii', 0x0000, 0, 1, 0x00)     # HEADER item
    map_data += struct.pack('<HHii', 0x1000, 0, 1, 0x70)     # MAP_LIST item

    dex = bytearray(0x70 + len(map_data))

    dex[0:8]  = b"dex\n035\0"                                # magic
    struct.pack_into('<I', dex, 32,  len(dex))               # file_size
    struct.pack_into('<I', dex, 36,  0x70)                   # header_size
    struct.pack_into('<I', dex, 40,  0x12345678)             # endian_tag
    struct.pack_into('<I', dex, 52,  0x70)                   # map_off
    struct.pack_into('<I', dex, 104, len(map_data))          # data_size
    struct.pack_into('<I', dex, 108, 0x70)                   # data_off
    dex[0x70:] = map_data

    # SHA-1 over [32:]
    sha = hashlib.sha1(bytes(dex[32:])).digest()
    dex[12:32] = sha

    # Adler-32 over [12:]
    a, b = 1, 0
    for byte in dex[12:]:
        a = (a + byte) % 65521
        b = (b + a) % 65521
    struct.pack_into('<I', dex, 8, (b << 16) | a)

    return bytes(dex)

# ─────────────────────────────────────────────────────────────────────────────
# Android Binary XML (AXML) builder for AndroidManifest.xml
# ─────────────────────────────────────────────────────────────────────────────

ANDROID_NS = "http://schemas.android.com/apk/res/android"

# android.R.attr resource IDs for common manifest attributes
ATTR_RES_IDS = {
    'versionCode':      0x0101021B,
    'versionName':      0x0101021C,
    'minSdkVersion':    0x0101020C,
    'targetSdkVersion': 0x01010270,
    'name':             0x01010003,
    'label':            0x01010001,
    'exported':         0x01010010,
    'allowBackup':      0x01010280,
    'icon':             0x01010002,
}

# ResTable_value dataType constants
T_STR  = 0x03
T_INT  = 0x10
T_BOOL = 0x12
T_REF  = 0x01


class AXMLWriter:
    """Builds an Android Binary XML (AXML) byte stream."""

    START_NS  = 0x0100
    END_NS    = 0x0101
    START_TAG = 0x0102
    END_TAG   = 0x0103

    def __init__(self):
        self._strings  = []
        self._str_idx  = {}
        self._body     = b''

    # ── String pool ──────────────────────────────────────────────

    def _si(self, s: str) -> int:
        if s not in self._str_idx:
            self._str_idx[s] = len(self._strings)
            self._strings.append(s)
        return self._str_idx[s]

    # ── Common chunk header ───────────────────────────────────────

    def _chunk(self, ctype: int, extra: bytes, line: int = 1) -> bytes:
        size = 0x10 + len(extra)
        return struct.pack('<HHIII', ctype, 0x10, size, line, 0xFFFFFFFF) + extra

    # ── Namespace ────────────────────────────────────────────────

    def start_ns(self, prefix: str, uri: str, line: int = 1):
        p, u = self._si(prefix), self._si(uri)
        self._body += self._chunk(self.START_NS, struct.pack('<II', p, u), line)

    def end_ns(self, prefix: str, uri: str, line: int = 1):
        p, u = self._si(prefix), self._si(uri)
        self._body += self._chunk(self.END_NS, struct.pack('<II', p, u), line)

    # ── Elements ─────────────────────────────────────────────────

    def start_tag(self, name: str, attrs: list, ns: str = None, line: int = 1):
        """
        attrs: list of (attr_name, dataType, value)
          android: attrs are auto-namespaced if their name is in ATTR_RES_IDS
          value: str for T_STR, int for T_INT/T_BOOL/T_REF
        """
        ns_idx   = self._si(ns) if ns else 0xFFFFFFFF
        name_idx = self._si(name)

        attr_bytes = b''
        for (aname, dtype, val) in attrs:
            has_android_ns = aname in ATTR_RES_IDS
            ans_idx = self._si(ANDROID_NS) if has_android_ns else 0xFFFFFFFF
            an_idx  = self._si(aname)
            if dtype == T_STR:
                raw = self._si(str(val))
                data = raw
            else:
                raw  = 0xFFFFFFFF
                data = int(val)
            # attr: ns(4) name(4) rawValue(4) [size=8,res0=0,dataType,data]
            attr_bytes += struct.pack('<IIIHBBI',
                ans_idx & 0xFFFFFFFF, an_idx, raw & 0xFFFFFFFF,
                8, 0, dtype, data & 0xFFFFFFFF)

        # start-element extension (after the common 16-byte header)
        # ns(4) name(4) attrStart(2) attrSize(2) attrCount(2) idIdx(2) classIdx(2) styleIdx(2)
        ext = struct.pack('<II', ns_idx & 0xFFFFFFFF, name_idx)
        ext += struct.pack('<HHHHHH', 0x14, 0x14, len(attrs), 0, 0, 0)
        extra = ext + attr_bytes

        size = 0x10 + len(extra)
        hdr  = struct.pack('<HHIII', self.START_TAG, 0x10, size, line, 0xFFFFFFFF)
        self._body += hdr + extra

    def end_tag(self, name: str, ns: str = None, line: int = 1):
        ns_idx   = self._si(ns) if ns else 0xFFFFFFFF
        name_idx = self._si(name)
        self._body += self._chunk(self.END_TAG,
            struct.pack('<II', ns_idx & 0xFFFFFFFF, name_idx), line)

    # ── Final build ───────────────────────────────────────────────

    def build(self) -> bytes:
        # Resource ID map: one entry per string in pool
        res_map_data = b''
        for s in self._strings:
            res_map_data += struct.pack('<I', ATTR_RES_IDS.get(s, 0))
        res_map = struct.pack('<HHI', 0x0180, 8, 8 + len(res_map_data)) + res_map_data

        pool = build_string_pool(self._strings, chunk_type=0x0001)

        content   = pool + res_map + self._body
        file_size = 8 + len(content)
        header    = struct.pack('<HHI', 0x0003, 8, file_size)
        return header + content


def build_manifest() -> bytes:
    """Build AndroidManifest.xml in binary AXML format."""
    w = AXMLWriter()

    w.start_ns('android', ANDROID_NS, line=1)

    # <manifest package="..." android:versionCode="1" android:versionName="1.0">
    w.start_tag('manifest', [
        ('package',      T_STR, PKG_NAME),
        ('versionCode',  T_INT, 1),
        ('versionName',  T_STR, '1.0'),
    ], line=2)

    # <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>
    w.start_tag('uses-sdk', [
        ('minSdkVersion',    T_INT, 21),
        ('targetSdkVersion', T_INT, 33),
    ], line=3)
    w.end_tag('uses-sdk', line=3)

    # <application android:label="SecureVault" android:allowBackup="true">
    w.start_tag('application', [
        ('label',       T_STR,  APP_LABEL),
        ('allowBackup', T_BOOL, 0xFFFFFFFF),
    ], line=4)

    # <activity android:name=".MainActivity" android:exported="true">
    w.start_tag('activity', [
        ('name',     T_STR,  '.MainActivity'),
        ('exported', T_BOOL, 0xFFFFFFFF),
    ], line=5)

    # <intent-filter>
    w.start_tag('intent-filter', [], line=6)

    # <action android:name="android.intent.action.MAIN"/>
    w.start_tag('action', [('name', T_STR, 'android.intent.action.MAIN')], line=7)
    w.end_tag('action', line=7)

    # <category android:name="android.intent.category.LAUNCHER"/>
    w.start_tag('category', [('name', T_STR, 'android.intent.category.LAUNCHER')], line=8)
    w.end_tag('category', line=8)

    w.end_tag('intent-filter', line=9)
    w.end_tag('activity', line=10)
    w.end_tag('application', line=11)
    w.end_tag('manifest', line=12)
    w.end_ns('android', ANDROID_NS, line=13)

    return w.build()


# ─────────────────────────────────────────────────────────────────────────────
# resources.arsc builder
# ─────────────────────────────────────────────────────────────────────────────

def build_resources_arsc() -> bytes:
    """
    Build a resources.arsc with one package (0x7F) and one type ("string").

    Layout:
      [ResTable header  – 12 bytes]
      [Global StringPool  – all string VALUES]
      [Package chunk]
        [Package header – 288 bytes]
        [typeStrings StringPool]
        [keyStrings StringPool]
        [TypeSpec chunk]
        [Type chunk (default config)]
    """

    # ── String resources to embed ─────────────────────────────────
    # key_name: value
    res_strings = {
        'app_name':        APP_LABEL,
        'app_version':     '1.0.0',
        'flag':            FLAG,
        'api_key':         API_KEY,
        'db_password':     DB_PASS,
        'admin_password':  ADMIN_PASS,
        'welcome_message': 'Welcome to SecureVault. Your data is protected.',
        'hint':            HINT,
        'btn_login':       'Login',
        'btn_logout':      'Logout',
        'hint_username':   'Enter username',
        'hint_password':   'Enter password',
        'error_invalid':   'Invalid credentials. Please try again.',
        'error_network':   'Network error. Check your connection.',
        'success_login':   'Login successful!',
    }

    keys   = list(res_strings.keys())
    values = list(res_strings.values())
    n      = len(keys)

    # ── Global string pool (values) ───────────────────────────────
    # Index 0 must be empty string (convention)
    global_vals     = [''] + values
    # Map value string → index in global pool
    val_idx         = {v: i + 1 for i, v in enumerate(values)}
    global_pool     = build_string_pool(global_vals, chunk_type=0x0001)

    # ── Type strings pool ─────────────────────────────────────────
    type_pool = build_string_pool(['string'], chunk_type=0x0001)

    # ── Key strings pool ──────────────────────────────────────────
    key_pool = build_string_pool(keys, chunk_type=0x0001)

    # ── TypeSpec chunk (type id=1, "string") ─────────────────────
    # ResChunk_header(8) + id(1)+res0(1)+res1(2)+entryCount(4) then flags[]
    typespec  = struct.pack('<HHI', 0x0202, 8, 8 + n * 4)  # chunk hdr
    typespec += struct.pack('<BBHI', 1, 0, 0, n)             # id, res0, res1, entryCount
    typespec += b'\x00' * (n * 4)                            # specFlags (all PUBLIC)

    # ── Type chunk (type id=1, default config) ────────────────────
    # ResTable_config: 32 bytes (size=32, rest zeros → default/universal config)
    config     = struct.pack('<I', 32) + b'\x00' * 28

    # Entry offsets: each simple entry is 8 (ResTable_entry) + 8 (ResTable_value) = 16 bytes
    entry_size = 16
    offsets    = [i * entry_size for i in range(n)]

    # Header size for ResTable_type:
    # ResChunk_header(8) + id(1)+flags(1)+res1(2) + entryCount(4) + entriesStart(4) + config(32) = 52
    type_hdr_sz   = 52
    entries_start = type_hdr_sz + n * 4        # after header + offset table
    total_type_sz = entries_start + n * entry_size

    type_chunk  = struct.pack('<HHI', 0x0201, type_hdr_sz, total_type_sz)  # chunk hdr
    type_chunk += struct.pack('<BBHI', 1, 0, 0, n)                          # id, flags, res1, entryCount
    type_chunk += struct.pack('<I', entries_start)                           # entriesStart
    type_chunk += config                                                     # config (32 bytes)
    for o in offsets:
        type_chunk += struct.pack('<I', o)                                   # offset table

    # Entries: ResTable_entry (8 bytes) + ResTable_value (8 bytes)
    for i, key in enumerate(keys):
        val   = res_strings[key]
        v_idx = val_idx[val]
        # ResTable_entry: size(2) + flags(2) + key(4)
        type_chunk += struct.pack('<HHI', 8, 0, i)
        # ResTable_value: size(2) + res0(1) + dataType(1) + data(4)
        type_chunk += struct.pack('<HBBI', 8, 0, T_STR, v_idx)

    # ── Package chunk ─────────────────────────────────────────────
    pkg_hdr_sz = 288
    type_strings_off = pkg_hdr_sz                           # right after pkg header
    key_strings_off  = pkg_hdr_sz + len(type_pool)

    pkg_body = type_pool + key_pool + typespec + type_chunk
    pkg_total = pkg_hdr_sz + len(pkg_body)

    # Package header: ResChunk_header(8) + id(4) + name(256) + typeStrings(4) + lastPublicType(4)
    #                  + keyStrings(4) + lastPublicKey(4) + typeIdOffset(4) = 288 bytes total
    pkg_name_utf16 = PKG_NAME.encode('utf-16-le')
    pkg_name_field = pkg_name_utf16 + b'\x00' * (256 - len(pkg_name_utf16))

    pkg_chunk  = struct.pack('<HHI', 0x0200, pkg_hdr_sz, pkg_total)   # chunk hdr
    pkg_chunk += struct.pack('<I', 0x7F)                               # id
    pkg_chunk += pkg_name_field                                        # name[128] as UTF-16
    pkg_chunk += struct.pack('<IIIII',
        type_strings_off,  # typeStrings
        1,                  # lastPublicType
        key_strings_off,   # keyStrings
        n,                  # lastPublicKey
        0,                  # typeIdOffset
    )
    pkg_chunk += pkg_body

    # ── ResTable (top-level) ──────────────────────────────────────
    content    = global_pool + pkg_chunk
    total_sz   = 12 + len(content)
    res_table  = struct.pack('<HHI', 0x0002, 12, total_sz)   # ResTable header
    res_table += struct.pack('<I', 1)                         # packageCount
    res_table += content

    return res_table


# ─────────────────────────────────────────────────────────────────────────────
# APK assembler
# ─────────────────────────────────────────────────────────────────────────────

def build_apk(out_path: str):
    manifest      = build_manifest()
    resources     = build_resources_arsc()
    dex           = build_dex()

    with zipfile.ZipFile(out_path, 'w') as z:
        # AndroidManifest.xml – STORED (no compression) as required
        z.writestr(zipfile.ZipInfo('AndroidManifest.xml'), manifest,
                   compress_type=zipfile.ZIP_STORED)
        # classes.dex
        z.writestr(zipfile.ZipInfo('classes.dex'), dex,
                   compress_type=zipfile.ZIP_STORED)
        # resources.arsc – STORED as required by Android
        z.writestr(zipfile.ZipInfo('resources.arsc'), resources,
                   compress_type=zipfile.ZIP_STORED)

    size = os.path.getsize(out_path)
    print(f'[+] APK written → {out_path}  ({size} bytes)')


# ─────────────────────────────────────────────────────────────────────────────
# Entrypoint
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == '__main__':
    out = Path(__file__).parent / 'challenge' / 'SecureVault.apk'
    out.parent.mkdir(exist_ok=True)
    build_apk(str(out))
    print('[+] Done.')
