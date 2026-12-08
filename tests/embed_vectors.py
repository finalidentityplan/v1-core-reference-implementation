#!/usr/bin/env python3
"""Embed the normative vector into tests/fip1_vectors.h.

The vector file is not stored in this repository: it comes from the
v1-core-spec submodule at spec/core-spec/vectors/fip1-vectors.json.
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
v = json.loads((ROOT / "spec/core-spec/vectors/fip1-vectors.json").read_text())

def cstr(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'

fields = [
    "entropy_hex", "mnemonic", "pk_set_hex", "certificate_hex", "H_hex",
    "active_package_sha256", "challenge_package_sha256", "nonce_hex", "r_hex",
]
out = ["/* Generated from spec/core-spec/vectors/fip1-vectors.json. */",
       "#ifndef FIP1_VECTORS_H", "#define FIP1_VECTORS_H", ""]
for k in fields:
    out.append(f"#define FIP1_VEC_{k.upper()} {cstr(v[k])}")
out += [
    f'#define FIP1_VEC_ACTIVE_LEN {v["active_package_len"]}u',
    f'#define FIP1_VEC_CHALLENGE_LEN {v["challenge_package_len"]}u',
    f'#define FIP1_VEC_NOT_BEFORE {v["not_before"]}ULL',
    f'#define FIP1_VEC_NOT_AFTER {v["not_after"]}ULL',
    "", "#endif", "",
]
(ROOT / "tests/fip1_vectors.h").write_text("\n".join(out))
print("wrote tests/fip1_vectors.h")
