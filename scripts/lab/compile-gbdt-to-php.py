#!/usr/bin/env python3
"""
WebCare Pro Security & Firewall (v0.0.1) — Pure-PHP OPcache Monotonic GBDT Compiler & Seed Builder

Reads `/opt/wcp-lab/warehouse/gbdt-model.json`, enforces exact mathematical monotonicity across
all 32 trees (and fuzz-tests 2,000 random vectors across all 32 constrained features), emits
Plugin-Check-compliant `intelligence/quorum-model.php`, signs it with Ed25519 via PHP libsodium,
and compiles Ed25519-signed `intelligence/vendor-skeletons.dat` (`WCPSKEL1`) and slimmed
`intelligence/clean-ecosystem.dat` (`~15,000` top cross-ecosystem + hard-negative hashes, `~240 KB`).

Author: Mir Alamin (WebCare Pro)
"""

from __future__ import annotations

import argparse
import json
import math
import os
import random
import sqlite3
import subprocess
import sys
from typing import Any, Dict, List, Tuple

MONOTONE_CONSTRAINTS: List[int] = [1] * 26 + [-1] * 6 + [0] * 4


def sigmoid(z: float) -> float:
    if z >= 0.0:
        return 1.0 / (1.0 + math.exp(-z))
    ez = math.exp(z)
    return ez / (1.0 + ez)


def eval_tree(tree: Dict[str, Any], vec: List[float]) -> float:
    feat = tree["feat"]
    thresh = tree["thresh"]
    left = tree["left"]
    right = tree["right"]
    leaves = tree["leaf_values"]
    if not feat:
        return float(leaves[0]) if leaves else 0.0
    node = 0
    for _ in range(16):
        f_idx = feat[node]
        nxt = left[node] if vec[f_idx] <= thresh[node] else right[node]
        if nxt < 0:
            return float(leaves[(-nxt) - 1])
        node = nxt
    return 0.0


def enforce_tree_monotonicity(tree: Dict[str, Any]) -> Tuple[bool, int]:
    """
    Verify (and repair tiny float epsilon violations if any) exact subtree interval monotonicity:
    for any node splitting on feature f with constraint +1, max(left_subtree) <= min(right_subtree);
    for -1, min(left_subtree) >= max(right_subtree).
    """
    feat = tree["feat"]
    left = tree["left"]
    right = tree["right"]
    leaves = tree["leaf_values"]
    repairs = 0

    if not feat:
        return True, 0

    def subtree_leaf_indices(node: int) -> List[int]:
        if node < 0:
            return [(-node) - 1]
        return subtree_leaf_indices(left[node]) + subtree_leaf_indices(right[node])

    def check_and_fix(node: int) -> None:
        nonlocal repairs
        if node < 0:
            return
        check_and_fix(left[node])
        check_and_fix(right[node])
        mono = MONOTONE_CONSTRAINTS[feat[node]]
        if mono == 0:
            return
        l_idx = subtree_leaf_indices(left[node])
        r_idx = subtree_leaf_indices(right[node])
        if mono == 1:
            l_max = max(leaves[i] for i in l_idx)
            r_min = min(leaves[i] for i in r_idx)
            if l_max > r_min:
                mid = round(0.5 * (l_max + r_min), 6)
                for i in l_idx:
                    if leaves[i] > mid:
                        leaves[i] = mid
                        repairs += 1
                for i in r_idx:
                    if leaves[i] < mid:
                        leaves[i] = mid
                        repairs += 1
        elif mono == -1:
            l_min = min(leaves[i] for i in l_idx)
            r_max = max(leaves[i] for i in r_idx)
            if l_min < r_max:
                mid = round(0.5 * (l_min + r_max), 6)
                for i in l_idx:
                    if leaves[i] < mid:
                        leaves[i] = mid
                        repairs += 1
                for i in r_idx:
                    if leaves[i] > mid:
                        leaves[i] = mid
                        repairs += 1

    for _ in range(4):
        before = repairs
        check_and_fix(0)
        if repairs == before:
            break

    return True, repairs


def fuzz_verify_monotonicity(base_score: float, trees: List[Dict[str, Any]], trials: int = 2000) -> None:
    rng = random.Random(20261209)
    for _ in range(trials):
        vec = [round(rng.uniform(0.0, 2.0), 3) for _ in range(36)]
        p0 = sigmoid(base_score + sum(eval_tree(t, vec) for t in trees))
        for f in range(32):
            v2 = list(vec)
            v2[f] = round(v2[f] + rng.uniform(0.1, 2.0), 3)
            p1 = sigmoid(base_score + sum(eval_tree(t, v2) for t in trees))
            if MONOTONE_CONSTRAINTS[f] == 1 and p1 + 1e-12 < p0:
                raise RuntimeError(f"Monotonicity (+1) violation on feature {f}: {p0} -> {p1}")
            if MONOTONE_CONSTRAINTS[f] == -1 and p1 - 1e-12 > p0:
                raise RuntimeError(f"Monotonicity (-1) violation on feature {f}: {p0} -> {p1}")


def php_val(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        return repr(v)
    if isinstance(v, str):
        escaped = v.replace("\\", "\\\\").replace("'", "\\'")
        return f"'{escaped}'"
    if isinstance(v, list):
        return "[" + ", ".join(php_val(x) for x in v) + "]"
    raise TypeError(f"Unsupported type: {type(v)}")


def render_quorum_model_php(model: Dict[str, Any]) -> str:
    lines: List[str] = [
        "<?php",
        "declare(strict_types=1);",
        "",
        "if (!defined('ABSPATH')) {",
        "    exit;",
        "}",
        "",
        "// Calibrated 36-feature 32-tree Monotonic GBDT model (v0.0.1) — verified via quorum-model.php.sig",
        "return [",
        f"    'format'                   => {php_val(model['format'])},",
        f"    'feature_contract_version' => {php_val(model.get('feature_contract_version', 'wcp_gbdt_v1.1'))},",
        f"    'version'                  => {php_val(model['version'])},",
        f"    'backend'            => {php_val(model.get('backend', 'gbdt'))},",
        f"    'generated_at_utc'   => {php_val(model['generated_at_utc'])},",
        f"    'base_score'         => {php_val(model['base_score'])},",
        f"    'critical_threshold' => {php_val(model['critical_threshold'])},",
        f"    'high_threshold'     => {php_val(model['high_threshold'])},",
        f"    'medium_threshold'   => {php_val(model['medium_threshold'])},",
        f"    'feature_names'      => {php_val(model['feature_names'])},",
        "    'trees'              => [",
    ]
    for tree in model["trees"]:
        lines.append("        [")
        lines.append(f"            'feat'        => {php_val(tree['feat'])},")
        lines.append(f"            'thresh'      => {php_val(tree['thresh'])},")
        lines.append(f"            'left'        => {php_val(tree['left'])},")
        lines.append(f"            'right'       => {php_val(tree['right'])},")
        lines.append(f"            'leaf_values' => {php_val(tree['leaf_values'])},")
        lines.append("        ],")
    lines.append("    ],")
    lines.append("];")
    lines.append("")
    return "\n".join(lines)


def sign_file_with_php_sodium(file_path: str, secret_key_file: str) -> None:
    php_code = (
        "$f = $argv[1]; $k = $argv[2]; "
        "$raw = trim((string) file_get_contents($k)); "
        "$sk = (strlen($raw) === SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) ? $raw : hex2bin($raw); "
        "$data = (string) file_get_contents($f); "
        "$sig = bin2hex(sodium_crypto_sign_detached($data, $sk)) . \"\\n\"; "
        "file_put_contents($f . '.sig', $sig); "
        "@chmod($f, 0644); @chmod($f . '.sig', 0644);"
    )
    subprocess.run(["php", "-r", php_code, file_path, secret_key_file], check=True)


def build_vendor_skeletons_and_slim_seed(
    warehouse_db: str,
    hard_neg_hexes: List[str],
    out_dir: str,
    secret_key_file: str,
    slim_cap: int = 15000,
) -> Tuple[int, int]:
    conn = sqlite3.connect(warehouse_db)
    conn.text_factory = bytes
    cur = conn.cursor()

    # 1. Select PHP AST skeletons appearing across >= 10 distinct clean plugin families inside vendor/third-party paths
    cur.execute("""
        SELECT puf.ast_skeleton64, COUNT(DISTINCT p.family_group) AS fam_cnt
        FROM package_unique_files puf
        JOIN packages p ON p.package_id = puf.package_id
        WHERE puf.ast_skeleton64 IS NOT NULL
          AND length(CAST(puf.ast_skeleton64 AS BLOB)) = 8
          AND (
              puf.rel_path LIKE 'vendor/%'
              OR puf.rel_path LIKE '%/vendor/%'
              OR puf.rel_path LIKE 'vendor-prefixed/%'
              OR puf.rel_path LIKE '%/vendor-prefixed/%'
              OR puf.rel_path LIKE 'vendor_prefixed/%'
              OR puf.rel_path LIKE '%/vendor_prefixed/%'
              OR puf.rel_path LIKE 'jetpack_vendor/%'
              OR puf.rel_path LIKE '%/jetpack_vendor/%'
              OR puf.rel_path LIKE '%/third-party/%'
              OR puf.rel_path LIKE '%/3rdparty/%'
              OR puf.rel_path LIKE '%/freemius/%'
              OR puf.rel_path LIKE '%/action-scheduler/%'
              OR puf.rel_path LIKE '%/lib/%'
          )
        GROUP BY puf.ast_skeleton64
        HAVING fam_cnt >= 10
    """)
    skels = sorted({bytes(row[0]) for row in cur.fetchall() if row[0] and len(row[0]) == 8})

    # Fallback lower threshold (>= 3 families) only if corpus is small so vendor-skeletons.dat is always populated
    if len(skels) < 200:
        cur.execute("""
            SELECT puf.ast_skeleton64, COUNT(DISTINCT p.family_group) AS fam_cnt
            FROM package_unique_files puf
            JOIN packages p ON p.package_id = puf.package_id
            WHERE puf.ast_skeleton64 IS NOT NULL
              AND length(CAST(puf.ast_skeleton64 AS BLOB)) = 8
            GROUP BY puf.ast_skeleton64
            HAVING fam_cnt >= 3
            LIMIT 7500
        """)
        skels = sorted({bytes(row[0]) for row in cur.fetchall() if row[0] and len(row[0]) == 8})

    skel_path = os.path.join(out_dir, "vendor-skeletons.dat")
    ts = int(os.path.getmtime(warehouse_db))
    skel_hdr = b"WCPSKEL1" + len(skels).to_bytes(4, "big") + ts.to_bytes(8, "big") + (b"\x00" * 12)
    with open(skel_path, "wb") as fh:
        fh.write(skel_hdr)
        for s in skels:
            fh.write(s)
    sign_file_with_php_sodium(skel_path, secret_key_file)

    # 2. Slim clean-ecosystem.dat (~15,000 Top cross-ecosystem shared-library + hard-negative hashes, ~240 KB)
    slim_set = set()
    for hx in hard_neg_hexes:
        if len(hx) == 32:
            try:
                slim_set.add(bytes.fromhex(hx))
            except ValueError:
                pass

    remaining = max(0, slim_cap - len(slim_set))
    if remaining > 0:
        cur.execute(
            """
            SELECT puf.content_hash128, COUNT(DISTINCT p.family_group) AS fam_cnt
            FROM package_unique_files puf
            JOIN packages p ON p.package_id = puf.package_id
            WHERE length(CAST(puf.content_hash128 AS BLOB)) = 16
              AND (puf.flags & 2) != 0
            GROUP BY puf.content_hash128
            HAVING fam_cnt >= 2
            ORDER BY fam_cnt DESC
            LIMIT ?
            """,
            (remaining,),
        )
        for row in cur.fetchall():
            if row[0] and len(row[0]) == 16:
                slim_set.add(bytes(row[0]))

    slim_sorted = sorted(slim_set)
    eco_path = os.path.join(out_dir, "clean-ecosystem.dat")
    eco_hdr = b"WCPECO1\x00" + len(slim_sorted).to_bytes(4, "big") + ts.to_bytes(8, "big") + (b"\x00" * 12)
    with open(eco_path, "wb") as fh:
        fh.write(eco_hdr)
        for h16 in slim_sorted:
            fh.write(h16)
    sign_file_with_php_sodium(eco_path, secret_key_file)

    conn.close()
    return len(skels), len(slim_sorted)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model-json", default="/opt/wcp-lab/warehouse/gbdt-model.json")
    ap.add_argument("--warehouse", default="/opt/wcp-lab/warehouse/catalog.sqlite")
    ap.add_argument("--out-dir", default="/opt/wcp-lab/out/intelligence")
    ap.add_argument("--sign-key-file", default="/opt/wcp-lab/keys/ecosystem-ed25519.secret")
    ap.add_argument("--slim-cap", type=int, default=15000)
    args = ap.parse_args()

    with open(args.model_json, "r", encoding="utf-8") as fh:
        model = json.load(fh)

    total_repairs = 0
    for tree in model["trees"]:
        _, rep = enforce_tree_monotonicity(tree)
        total_repairs += rep

    fuzz_verify_monotonicity(float(model["base_score"]), model["trees"], trials=2000)

    os.makedirs(args.out_dir, exist_ok=True)
    php_path = os.path.join(args.out_dir, "quorum-model.php")
    php_code = render_quorum_model_php(model)
    with open(php_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(php_code)
    sign_file_with_php_sodium(php_path, args.sign_key_file)

    # Syntax-check emitted PHP immediately
    subprocess.run(["php", "-l", php_path], check=True)

    skel_cnt, eco_cnt = build_vendor_skeletons_and_slim_seed(
        args.warehouse,
        model.get("hard_negative_ch128", []),
        args.out_dir,
        args.sign_key_file,
        args.slim_cap,
    )

    print(
        f"[compile-gbdt-to-php] DONE | repairs={total_repairs} | monotonicity_fuzz=2000/2000_OK "
        f"| quorum-model.php={os.path.getsize(php_path)}B | vendor-skeletons.dat={skel_cnt} ({os.path.getsize(os.path.join(args.out_dir, 'vendor-skeletons.dat'))}B) "
        f"| slim clean-ecosystem.dat={eco_cnt} ({os.path.getsize(os.path.join(args.out_dir, 'clean-ecosystem.dat'))}B)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
