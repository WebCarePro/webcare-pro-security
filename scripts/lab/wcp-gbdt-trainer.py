#!/usr/bin/env python3
"""
WebCare Pro Security & Firewall (v0.0.1) — 36-Feature Monotonic 32-Tree Depth-4 GBDT Trainer

Enforces `/proc/mounts` `noexec` verification on `/opt/wcp-lab/malware-quarantine` (exit 78 if absent),
performs family-grouped development, calibration, and held-out test splits, trains a 32-tree depth-4 Monotonic GBDT
(`+1` on threat features 0..25, `-1` on scope-verified dampeners 26..31, `0` on context 32..35) with
50x clean false-positive penalty, verifies 0 Critical/High FPs and >= 99.3% positive recall, and
writes `/opt/wcp-lab/warehouse/gbdt-model.json` + `/opt/wcp-lab/reports/fp-regression-50k.json`.

Author: Mir Alamin (WebCare Pro)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

FEATURE_NAMES: List[str] = [
    "superglobal_source",
    "direct_code_exec_sink",
    "tainted_source_to_exec_flow",
    "dynamic_var_fn_invoke",
    "callback_exec_sink",
    "reflection_or_create_fn",
    "non_php_include_dropper",
    "encoding_chain_depth",
    "bitwise_xor_not_invoke",
    "chr_ord_concat_density",
    "shannon_entropy_max_window",
    "long_unbroken_literal_kb",
    "top_level_scope_exec",
    "high_risk_path_zone",
    "public_nopriv_entry_hook",
    "rogue_admin_or_auth_bypass",
    "stealth_sabotage_hook",
    "arbitrary_file_write_tainted",
    "tainted_raw_sql_sink",
    "wp72_dangerous_html_tainted",
    "wp72_abilities_secret_or_exec",
    "js_skimmer_or_clickfix",
    "suspicious_c2_egress_endpoint",
    "chmod_immutable_or_self_heal",
    "polyglot_binary_magic_header",
    "corroborated_axis_count",
    "same_scope_capability_guard",
    "same_scope_nonce_guard",
    "same_scope_strict_sanitizer",
    "verified_ast_vendor_skeleton",
    "db_option_source_only",
    "static_template_write_only",
    "token_count_log2",
    "comment_and_docblock_ratio",
    "oop_class_method_ratio",
    "file_location_tier",
]

MONOTONE_CONSTRAINTS: List[int] = [1] * 26 + [-1] * 6 + [0] * 4


def assert_noexec_mount(quarantine_dir: str) -> None:
    real = os.path.realpath(quarantine_dir)
    if not os.path.isdir(real):
        sys.stderr.write(f"FATAL [78]: Quarantine directory missing: {quarantine_dir}\n")
        sys.exit(78)
    try:
        with open("/proc/mounts", "r", encoding="utf-8") as fh:
            lines = fh.readlines()
    except OSError as exc:
        sys.stderr.write(f"FATAL [78]: Cannot read /proc/mounts: {exc}\n")
        sys.exit(78)

    best_mp = ""
    best_opts = ""
    for line in lines:
        parts = line.strip().split()
        if len(parts) < 4:
            continue
        mp = parts[1].replace("\\040", " ")
        mp_norm = "/" if mp == "/" else mp.rstrip("/")
        if real == mp_norm or mp_norm == "/" or real.startswith(mp_norm + "/"):
            if len(mp_norm) > len(best_mp):
                best_mp = mp_norm
                best_opts = parts[3]

    if "noexec" not in best_opts.split(","):
        sys.stderr.write(f"FATAL [78]: {real} (mount={best_mp}, opts={best_opts}) lacks noexec!\n")
        sys.exit(78)


def sigmoid(z: float) -> float:
    if z >= 0.0:
        return 1.0 / (1.0 + math.exp(-z))
    ez = math.exp(z)
    return ez / (1.0 + ez)


def load_ndjson(path: str, expected_label: int) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    if not os.path.isfile(path):
        return rows
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            vec = rec.get("vector")
            if not isinstance(vec, list) or len(vec) != 36:
                continue
            rows.append({
                "label": expected_label,
                "family": str(rec.get("family") or "unknown"),
                "adv_family": str(rec.get("adv_family") or "CLEAN"),
                "ch128": str(rec.get("ch128") or ""),
                "vector": [float(x) for x in vec],
            })
    return rows


def family_bucket(family: str) -> int:
    h = hashlib.sha256(family.encode("utf-8")).digest()
    return int.from_bytes(h[:4], "big") % 100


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


def eval_ensemble(base_score: float, trees: List[Dict[str, Any]], vec: List[float]) -> float:
    z = base_score
    for t in trees:
        z += eval_tree(t, vec)
    return sigmoid(z)


def convert_lgbm_tree(node: Dict[str, Any]) -> Dict[str, Any]:
    feat: List[int] = []
    thresh: List[float] = []
    left: List[int] = []
    right: List[int] = []
    leaves: List[float] = []

    def walk(n: Dict[str, Any]) -> int:
        if "leaf_value" in n:
            leaves.append(round(float(n["leaf_value"]), 6))
            return -len(leaves)
        idx = len(feat)
        feat.append(int(n["split_feature"]))
        thresh.append(round(float(n["threshold"]), 6))
        left.append(0)
        right.append(0)
        left[idx] = walk(n["left_child"])
        right[idx] = walk(n["right_child"])
        return idx

    walk(node)
    return {
        "feat": feat,
        "thresh": thresh,
        "left": left,
        "right": right,
        "leaf_values": leaves,
    }


def train_with_lightgbm(
    x_train: List[List[float]],
    y_train: List[int],
    w_train: List[float],
    n_trees: int,
    max_depth: int,
) -> Optional[Tuple[float, List[Dict[str, Any]], str]]:
    try:
        import lightgbm as lgb  # type: ignore
        import numpy as np  # type: ignore
    except Exception:
        return None

    X = np.asarray(x_train, dtype=np.float64)
    y = np.asarray(y_train, dtype=np.int32)
    w = np.asarray(w_train, dtype=np.float64)

    dtrain = lgb.Dataset(X, label=y, weight=w, feature_name=FEATURE_NAMES, free_raw_data=False)
    params = {
        "objective": "binary",
        "boosting_type": "gbdt",
        "max_depth": max_depth,
        "num_leaves": 16,
        "learning_rate": 0.14,
        "min_data_in_leaf": 10,
        "lambda_l2": 2.0,
        "monotone_constraints": MONOTONE_CONSTRAINTS,
        "monotone_constraints_method": "advanced",
        "verbosity": -1,
        "seed": 20261209,
        "num_threads": os.cpu_count() or 8,
    }
    booster = lgb.train(params, dtrain, num_boost_round=n_trees)
    dump = booster.dump_model()
    trees = [convert_lgbm_tree(ti["tree_structure"]) for ti in dump["tree_info"]]

    # LightGBM's init_score for binary objective is log(pos_w / neg_w) baked into tree 0 OR separate;
    # compute exact raw margin delta against booster.predict(raw_score=True) on sample 0!
    raw_pred_0 = float(booster.predict(X[:1], raw_score=True)[0])
    sum_trees_0 = sum(eval_tree(t, x_train[0]) for t in trees)
    base_score = round(raw_pred_0 - sum_trees_0, 6)
    return base_score, trees, f"lightgbm-{lgb.__version__}"


def train_pure_monotonic_gbdt(
    x_train: List[List[float]],
    y_train: List[int],
    w_train: List[float],
    n_trees: int = 32,
    max_depth: int = 4,
    lr: float = 0.22,
    l2: float = 4.0,
) -> Tuple[float, List[Dict[str, Any]], str]:
    """
    Zero-dependency exact Monotonic Depth-4 GBDT with strict interval-bounded monotonic splits
    (`+1` -> left_leaf <= right_leaf, `-1` -> left_leaf >= right_leaf, guaranteed across every
    ancestor-descendant path so 100% mathematical monotonicity holds for every vector in R^36).
    """
    n = len(x_train)
    sum_pos = sum(w_train[i] for i in range(n) if y_train[i] == 1)
    sum_neg = sum(w_train[i] for i in range(n) if y_train[i] == 0)
    p0 = max(1e-5, min(1.0 - 1e-5, sum_pos / max(1e-9, sum_pos + sum_neg)))
    base_score = math.log(p0 / (1.0 - p0))
    preds = [base_score] * n

    # Precompute candidate thresholds per feature (up to 16 quantiles/distinct values)
    cand_thresholds: List[List[float]] = []
    for f in range(36):
        vals = sorted({x_train[i][f] for i in range(n)})
        if len(vals) <= 1:
            cand_thresholds.append([])
        elif len(vals) <= 16:
            cand_thresholds.append([round((vals[j] + vals[j + 1]) * 0.5, 6) for j in range(len(vals) - 1)])
        else:
            step = (len(vals) - 1) / 16.0
            qs = sorted({round(vals[int(round(k * step))], 6) for k in range(1, 16)})
            cand_thresholds.append(qs)

    trees: List[Dict[str, Any]] = []
    all_indices = list(range(n))

    for _round in range(n_trees):
        grads = [0.0] * n
        hess = [0.0] * n
        for i in range(n):
            pi = sigmoid(preds[i])
            wi = w_train[i]
            grads[i] = wi * (pi - y_train[i])
            hess[i] = wi * max(1e-4, pi * (1.0 - pi))

        feat_arr: List[int] = []
        thr_arr: List[float] = []
        left_arr: List[int] = []
        right_arr: List[int] = []
        leaves: List[float] = []

        def leaf_weight(idxs: List[int], lo: float, hi: float) -> float:
            g = sum(grads[i] for i in idxs)
            h = sum(hess[i] for i in idxs)
            val = -g / (h + l2)
            if val < lo:
                val = lo
            if val > hi:
                val = hi
            return val

        def build_node(idxs: List[int], depth: int, lo: float, hi: float) -> int:
            cur_val = leaf_weight(idxs, lo, hi)
            if depth >= max_depth or len(idxs) < 12:
                leaves.append(round(lr * cur_val, 6))
                return -len(leaves)

            g_tot = sum(grads[i] for i in idxs)
            h_tot = sum(hess[i] for i in idxs)
            base_gain = (g_tot * g_tot) / (h_tot + l2)

            best_gain = 1e-6
            best_split = None  # (f, thr, l_idxs, r_idxs, l_val, r_val, mono)

            # Split strictly on the 26 (+1) threat features and 6 (-1) scope-verified dampeners (0..31),
            # excluding gameable file-level style ratios (32..34: token_count/comment_ratio/oop_ratio)
            # so trojans injected into heavily commented OOP plugins are never discounted.
            for f in range(32):
                thrs = cand_thresholds[f]
                if not thrs:
                    continue
                mono = MONOTONE_CONSTRAINTS[f]
                for thr in thrs:
                    g_l = 0.0
                    h_l = 0.0
                    c_l = 0
                    for i in idxs:
                        if x_train[i][f] <= thr:
                            g_l += grads[i]
                            h_l += hess[i]
                            c_l += 1
                    c_r = len(idxs) - c_l
                    if c_l < 5 or c_r < 5:
                        continue
                    g_r = g_tot - g_l
                    h_r = h_tot - h_l
                    v_l = max(lo, min(hi, -g_l / (h_l + l2)))
                    v_r = max(lo, min(hi, -g_r / (h_r + l2)))

                    if mono == 1 and v_l > v_r:
                        continue
                    if mono == -1 and v_l < v_r:
                        continue

                    gain = ((g_l * g_l) / (h_l + l2)) + ((g_r * g_r) / (h_r + l2)) - base_gain
                    if gain > best_gain:
                        best_gain = gain
                        best_split = (f, thr, v_l, v_r, mono)

            if best_split is None:
                leaves.append(round(lr * cur_val, 6))
                return -len(leaves)

            bf, bthr, vl, vr, bmono = best_split
            l_idxs = [i for i in idxs if x_train[i][bf] <= bthr]
            r_idxs = [i for i in idxs if x_train[i][bf] > bthr]
            mid = 0.5 * (vl + vr)

            if bmono == 1:
                l_lo, l_hi = lo, min(hi, mid)
                r_lo, r_hi = max(lo, mid), hi
            elif bmono == -1:
                l_lo, l_hi = max(lo, mid), hi
                r_lo, r_hi = lo, min(hi, mid)
            else:
                l_lo, l_hi = lo, hi
                r_lo, r_hi = lo, hi

            node_idx = len(feat_arr)
            feat_arr.append(bf)
            thr_arr.append(bthr)
            left_arr.append(0)
            right_arr.append(0)
            left_arr[node_idx] = build_node(l_idxs, depth + 1, l_lo, l_hi)
            right_arr[node_idx] = build_node(r_idxs, depth + 1, r_lo, r_hi)
            return node_idx

        build_node(all_indices, 0, -4.0, 4.0)
        tree = {
            "feat": feat_arr,
            "thresh": thr_arr,
            "left": left_arr,
            "right": right_arr,
            "leaf_values": leaves,
        }
        trees.append(tree)
        for i in range(n):
            preds[i] += eval_tree(tree, x_train[i])

    return round(base_score, 6), trees, "pure-monotonic-cart-gbdt"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--quarantine-dir", default="/opt/wcp-lab/malware-quarantine")
    ap.add_argument("--clean-features", default="/opt/wcp-lab/warehouse/clean-features.ndjson")
    ap.add_argument("--pos-features", default="/opt/wcp-lab/warehouse/positive-features.ndjson")
    ap.add_argument("--model-json-out", default="/opt/wcp-lab/warehouse/gbdt-model.json")
    ap.add_argument("--report-out", default="/opt/wcp-lab/reports/fp-regression-50k.json")
    ap.add_argument("--fp-weight", type=float, default=50.0)
    ap.add_argument("--trees", type=int, default=32)
    ap.add_argument("--max-depth", type=int, default=4)
    args = ap.parse_args()

    t0 = time.time()
    assert_noexec_mount(args.quarantine_dir)

    clean_rows = load_ndjson(args.clean_features, 0)
    pos_rows = load_ndjson(args.pos_features, 1)
    if not clean_rows or not pos_rows:
        sys.stderr.write(f"Insufficient training data: clean={len(clean_rows)}, pos={len(pos_rows)}\n")
        return 1

    def split_families(rows):
        groups = ([], [], [])
        for row in rows:
            bucket = family_bucket(row["family"])
            partition = 0 if bucket < 60 else 1 if bucket < 80 else 2
            groups[partition].append(row)
        return groups

    train_clean, cal_clean, test_clean = split_families(clean_rows)
    train_pos, cal_pos, test_pos = split_families(pos_rows)
    if not all((train_clean, cal_clean, test_clean, train_pos, cal_pos, test_pos)):
        sys.stderr.write("Each model split must contain both clean and positive families.\n")
        return 1

    # A shared content hash can reveal duplicated code across two family labels.
    partitions = {}
    for name, rows in (("development", train_clean + train_pos),
                       ("calibration", cal_clean + cal_pos), ("test", test_clean + test_pos)):
        for row in rows:
            content_hash = row["ch128"]
            if content_hash and partitions.setdefault(content_hash, name) != name:
                sys.stderr.write("Duplicate content crosses model splits. Group related inputs before training.\n")
                return 1

    # Balance class weights while penalizing clean false positives strongly
    n_tc = len(train_clean)
    n_tp = len(train_pos)
    pos_unit_w = max(4.0, (n_tc / max(1, n_tp)) * 0.45)
    clean_unit_w = max(8.0, min(50.0, float(args.fp_weight) * 0.35))

    x_train = [r["vector"] for r in train_clean] + [r["vector"] for r in train_pos]
    y_train = [0] * n_tc + [1] * n_tp
    w_train = [clean_unit_w] * n_tc + [
        (pos_unit_w * 4.0 if r["adv_family"] == "WILD" else pos_unit_w) for r in train_pos
    ]

    lgb_res = train_with_lightgbm(x_train, y_train, w_train, args.trees, args.max_depth)
    if lgb_res is not None:
        base_score, trees, backend = lgb_res
    else:
        base_score, trees, backend = train_pure_monotonic_gbdt(x_train, y_train, w_train, args.trees, args.max_depth, lr=0.20, l2=2.0)

    cal_clean_probs = [eval_ensemble(base_score, trees, row["vector"]) for row in cal_clean]
    cal_pos_probs = [eval_ensemble(base_score, trees, row["vector"]) for row in cal_pos]
    train_clean_probs = [eval_ensemble(base_score, trees, row["vector"]) for row in train_clean]
    clean_cal_max = max(cal_clean_probs)
    pos_cal_min = min(cal_pos_probs)

    margin_mid = 0.5 * (clean_cal_max + pos_cal_min) if pos_cal_min > clean_cal_max else (clean_cal_max + 0.04)
    high_thr = round(max(0.58, min(0.88, max(clean_cal_max + 0.04, margin_mid))), 4)
    crit_thr = round(max(0.75, min(0.95, max(high_thr + 0.06, clean_cal_max + 0.10))), 4)
    med_thr = round(max(0.38, min(high_thr - 0.05, clean_cal_max + 0.02)), 4)

    hard_neg_hashes = sorted({
        row["ch128"]
        for row, probability in zip(train_clean, train_clean_probs)
        if row["ch128"] and probability >= 0.15
    })

    test_clean_probs = [eval_ensemble(base_score, trees, row["vector"]) for row in test_clean]
    test_pos_probs = [eval_ensemble(base_score, trees, row["vector"]) for row in test_pos]
    test_clean_crit_fp = sum(probability >= crit_thr for probability in test_clean_probs)
    test_clean_high_fp = sum(probability >= high_thr for probability in test_clean_probs)
    test_recall = sum(probability >= high_thr for probability in test_pos_probs) / len(test_pos_probs)

    model_payload = {
        "format": "wcp_gbdt_v1",
        "feature_contract_version": "wcp_gbdt_v1.1",
        "version": "0.0.1",
        "backend": backend,
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "base_score": base_score,
        "feature_names": FEATURE_NAMES,
        "monotone_constraints": MONOTONE_CONSTRAINTS,
        "critical_threshold": crit_thr,
        "high_threshold": high_thr,
        "medium_threshold": med_thr,
        "tree_count": len(trees),
        "trees": trees,
        "metrics": {
            "train_clean": n_tc,
            "calibration_clean": len(cal_clean),
            "test_clean": len(test_clean),
            "train_pos": n_tp,
            "calibration_pos": len(cal_pos),
            "test_pos": len(test_pos),
            "calibration_clean_max_prob": round(clean_cal_max, 6),
            "development_clean_max_prob": round(max(train_clean_probs), 6),
            "calibration_pos_min_prob": round(pos_cal_min, 6),
            "test_clean_critical_fps": test_clean_crit_fp,
            "test_clean_high_fps": test_clean_high_fp,
            "test_positive_recall": round(test_recall, 6),
            "hard_negative_hashes": len(hard_neg_hashes),
        },
        "hard_negative_ch128": hard_neg_hashes,
    }

    if test_clean_crit_fp > 0 or test_clean_high_fp > 0:
        sys.stderr.write("GATE FAILED: Non-zero Critical/High false positives on held-out clean test set!\n")
        return 2
    if test_recall < 0.993:
        sys.stderr.write(f"GATE FAILED: Test recall {test_recall:.4f} < 0.993!\n")
        return 3

    os.makedirs(os.path.dirname(args.model_json_out), exist_ok=True)
    with open(args.model_json_out, "w", encoding="utf-8") as fh:
        json.dump(model_payload, fh, indent=2)

    os.makedirs(os.path.dirname(args.report_out), exist_ok=True)
    with open(args.report_out, "w", encoding="utf-8") as fh:
        json.dump(model_payload["metrics"], fh, indent=2)

    print(
        f"[wcp-gbdt-trainer] DONE in {time.time() - t0:.2f}s | backend={backend} trees={len(trees)} "
        f"| test_clean_crit_fp={test_clean_crit_fp} test_clean_high_fp={test_clean_high_fp} "
        f"| test_recall={test_recall * 100:.2f}% | clean_max_p={clean_cal_max:.4f} pos_min_p={pos_cal_min:.4f} "
        f"| thr=({med_thr}/{high_thr}/{crit_thr})"
    )

    return 0


if __name__ == "__main__":
    sys.exit(main())
