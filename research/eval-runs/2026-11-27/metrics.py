"""Phase 6 metrics (VulnScope, 2026-11-27).

Pure computation over the JSON dumps written by harness.py. No fixture
source is read; no scanner output text is used — only file/line/rule/
severity/score/reachability fields.

Frozen ground truth (research/RESULTS.md SS5.1 + LABELS.md):
- vuln-app OSV: lodash 4.17.20 -> CVE-2020-28500, CVE-2021-23337,
  CVE-2025-13465, CVE-2026-4800; minimist 1.2.5 -> CVE-2021-44906.
  Matched by (package, version, CVE alias). The live-OSV triple set
  (osv-triples-*.json, snapshot date in environment.json) is the
  plan-S4.2 ground truth; LABELS.md's five are the expected subset and
  agreement is checked, not assumed.
- vuln-app Semgrep: (src/index.js, vulnscope.eval),
  (src/index.js, vulnscope.xss-innerhtml),
  (src/index.js, vulnscope.weak-crypto),
  (src/index.js, vulnscope.command-injection).
  DEVIATION from RESULTS.md SS5.1: the frozen labels carry no line
  numbers, so the +/-5-line test cannot be applied; matching is by
  file + rule only (recorded in RESULTS.md SS9).
- vuln-app Gitleaks: (.env, slack-bot-token), (.env, private-key).
- vuln-app Config: (package.json, config/install-scripts),
  (Dockerfile, config/docker-latest), (Dockerfile, config/docker-root),
  (.github/workflows/ci.yml, config/ci-force-install).
- clean-app / node-app: frozen expectation "no known finding expected"
  per class; every finding counts as FP (no manual review done, per
  task). Dependency findings that match a live OSV triple are flagged
  separately as advisory-backed (labelling ambiguity, see RESULTS.md).
- Distinct problems (H2): LABELS.md rows 1..10 (row 1 = all lodash
  advisories, row 7 = both secrets, row 9 = both Dockerfile rules).
- Frozen reachable (H1/H3): rows 1, 2 (lodash, minimist) + rows 3-6
  (SAST in src/index.js, reachable file). Secrets/config rows have no
  frozen reachability label and are excluded from reachable sets.

NDCG gain table: frozen in RESULTS.md SS3 (grade x multiplier).

Run: cd backend && venv python ../research/eval-runs/2026-11-27/metrics.py
"""

from __future__ import annotations

import json
import math
from pathlib import Path

OUT = Path(__file__).resolve().parent
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
GRADE = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
MULT = {"reachable": 1.0, "possibly-reachable": 0.5, "unreachable": 0.25}

# --- frozen labels: vuln-app -------------------------------------------
OSV_LABELS = {  # (package, version) -> set of expected CVE aliases
    ("lodash", "4.17.20"): {"CVE-2020-28500", "CVE-2021-23337",
                            "CVE-2025-13465", "CVE-2026-4800"},
    ("minimist", "1.2.5"): {"CVE-2021-44906"},
}
SEMGREP_LABELS = {
    ("src/index.js", "vulnscope.eval"),
    ("src/index.js", "vulnscope.xss-innerhtml"),
    ("src/index.js", "vulnscope.weak-crypto"),
    ("src/index.js", "vulnscope.command-injection"),
}
GITLEAKS_LABELS = {(".env", "slack-bot-token"), (".env", "private-key")}
CONFIG_LABELS = {
    ("package.json", "config/install-scripts"),
    ("Dockerfile", "config/docker-latest"),
    ("Dockerfile", "config/docker-root"),
    (".github/workflows/ci.yml", "config/ci-force-install"),
}
# labelled row id per finding (H2 distinct problems)
ROW_OSV = {("lodash", "4.17.20"): 1, ("minimist", "1.2.5"): 2}
ROW_SEMGREP = {"vulnscope.eval": 3, "vulnscope.xss-innerhtml": 4,
               "vulnscope.weak-crypto": 5, "vulnscope.command-injection": 6}
ROW_GITLEAKS = 7
ROW_CONFIG = {"config/install-scripts": 8, "config/docker-latest": 9,
              "config/docker-root": 9, "config/ci-force-install": 10}
REACHABLE_ROWS = {1, 2, 3, 4, 5, 6}


def load(name: str):
    return json.loads((OUT / name).read_text())


def prf(tp: int, fp: int, fn: int) -> dict:
    # Undefined (not zero) when the denominator is 0: e.g. a clean repo
    # with no findings and no ground truth has undefined, not 0, precision.
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f1 = (2 * p * r / (p + r) if (p is not None and r is not None and p + r)
          else None)
    return {"tp": tp, "fp": fp, "fn": fn,
            "precision": round(p, 4) if p is not None else None,
            "recall": round(r, 4) if r is not None else None,
            "f1": round(f1, 4) if f1 is not None else None}


def classify(f: dict, repo: str, live_triples: set) -> tuple[str, int | None]:
    """Return (class, labelled-row-id or None). class in TP/FP.
    live_triples: set of (package, version, cve-or-advisory) from the OSV
    snapshot for this repo (plan S4.2 dependency ground truth)."""
    if repo != "vuln-app":
        # Frozen expectation: no known finding expected (any class).
        if f["scanner"] == "osv":
            key = (f.get("package_name"), f.get("package_version"),
                   f.get("cve") or f.get("vuln_id"))
            advisory_backed = key in live_triples
            return ("FP-ADVISORY" if advisory_backed else "FP", None)
        return ("FP", None)
    if f["scanner"] == "osv":
        cves = OSV_LABELS.get((f.get("package_name"), f.get("package_version")), set())
        if (f.get("cve") in cves) or (f.get("vuln_id") in cves):
            return ("TP", ROW_OSV.get((f.get("package_name"), f.get("package_version"))))
        # A live-OSV triple outside LABELS.md (e.g. express) is a real
        # advisory for a pinned version: TP under plan S4.2 live ground
        # truth; the LABELS.md expectation gap is reported separately.
        key = (f.get("package_name"), f.get("package_version"),
               f.get("cve") or f.get("vuln_id"))
        if key in live_triples:
            return ("TP-LIVE", ROW_OSV.get((f.get("package_name"),
                                            f.get("package_version"))))
        return ("FP", None)
    if f["scanner"] == "semgrep" and f["category"] == "config":
        if (f.get("file_path"), f["rule_id"]) in CONFIG_LABELS:
            return ("TP", ROW_CONFIG.get(f["rule_id"]))
        return ("FP", None)
    if f["scanner"] == "semgrep":
        if (f.get("file_path"), f["rule_id"]) in SEMGREP_LABELS:
            return ("TP", ROW_SEMGREP.get(f["rule_id"]))
        return ("FP", None)
    if f["scanner"] == "gitleaks":
        if (f.get("file_path"), f["rule_id"]) in GITLEAKS_LABELS:
            return ("TP", ROW_GITLEAKS)
        return ("FP", None)
    return ("FP", None)


def class_metrics(findings: list[dict], repo: str, live_triples: set) -> dict:
    """Per-class + overall P/R/F1 for one finding list."""
    per_class = {"dependency": [0, 0, 0], "sast": [0, 0, 0],
                 "secret": [0, 0, 0], "config": [0, 0, 0]}
    gt_counts = {"dependency": 0, "sast": 0, "secret": 0, "config": 0}
    if repo == "vuln-app":
        gt_counts = {"dependency": len(live_triples), "sast": 4,
                     "secret": 2, "config": 4}
    rows_covered: set[int] = set()
    advisory_fp = 0
    for f in findings:
        cls, row = classify(f, repo, live_triples)
        cat = {"osv": "dependency"}.get(f["scanner"],
                                        f["category"] if f["category"] in per_class
                                        else "sast")
        if f["scanner"] == "semgrep" and f["category"] == "config":
            cat = "config"
        if cls in ("TP", "TP-LIVE"):
            per_class[cat][0] += 1
            if row is not None:
                rows_covered.add(row)
        elif cls == "FP-ADVISORY":
            per_class[cat][1] += 1
            advisory_fp += 1
        else:
            per_class[cat][1] += 1
    out = {}
    for cat, (tp, fp, _fn) in per_class.items():
        fn = max(gt_counts[cat] - tp, 0)
        out[cat] = prf(tp, fp, fn)
        out[cat]["gt"] = gt_counts[cat]
    tp = sum(v[0] for v in per_class.values())
    fp = sum(v[1] for v in per_class.values())
    fn = sum(max(gt_counts[c] - per_class[c][0], 0) for c in per_class)
    out["overall"] = prf(tp, fp, fn)
    out["overall"]["gt"] = sum(gt_counts.values())
    out["distinct_rows_covered"] = sorted(rows_covered)
    out["advisory_backed_fp"] = advisory_fp
    return out


def gain(f: dict) -> float:
    return GRADE.get(f["severity"], 0) * MULT.get(f.get("reachability") or
                                                  "possibly-reachable", 0.5)


def ndcg(ranked: list[dict]) -> float:
    top = ranked[:10]
    dcg = sum(gain(f) / math.log2(i + 2) for i, f in enumerate(top))
    ideal = sorted(ranked, key=lambda f: (-gain(f), -SEV_RANK.get(f["severity"], 0),
                                          -(f.get("risk_score") or 0)))[:10]
    idcg = sum(gain(f) / math.log2(i + 2) for i, f in enumerate(ideal))
    return round(dcg / idcg, 4) if idcg else 0.0


def reachable_critical_top10(ranked: list[dict], findings_by_key: dict,
                             live_cvss: dict) -> dict:
    """Frozen reachable-critical labelled items: rows 1-6 with critical
    severity (OSV: CVSS>=9.0; SAST: band critical). Returns the set and
    how many are in the top 10 of the given ranking."""
    rc: set[int] = set()
    for (pkg, ver), cves in OSV_LABELS.items():
        for cve in cves:
            if live_cvss.get((pkg, ver, cve), 0) >= 9.0:
                rc.add(ROW_OSV[(pkg, ver)])
    # SAST labelled rules are high/medium bands (vendored rules), never
    # critical, so they cannot be reachable-critical; recorded, not assumed.
    top_keys = {(f["scanner"], f["rule_id"], f.get("file_path"))
                for f in ranked[:10]}
    in_top = 0
    for row in sorted(rc):
        # row 1/2: any finding of that package+advisory in top 10 counts
        for key, f in findings_by_key.items():
            if f.get("_row") == row and key in top_keys:
                in_top += 1
                break
    return {"reachable_critical_rows": sorted(rc), "n": len(rc),
            "in_top10": in_top,
            "pct": round(100 * in_top / len(rc), 1) if rc else None}


def main() -> None:
    run_log = load("run-log.json")
    env = load("environment.json")
    results: dict = {"snapshot_date": env["date_utc"], "repos": {}}

    for repo in ("vuln-app", "clean-app", "node-app"):
        triples = load(f"osv-triples-{repo}.json")
        live_triples = {(t["package"], t["version"], t["cve"] or t["advisory"])
                        for t in triples}
        live_cvss: dict = {}
        sbom = load(f"sbom-{repo}.json")
        # CVSS per (package, version, cve) from the OSV baseline dump.
        for f in load(f"baseline-osv-{repo}.json"):
            if f.get("cvss") is not None:
                live_cvss[(f.get("package_name"), f.get("package_version"),
                           f.get("cve") or f.get("vuln_id"))] = f["cvss"]
        # Live-OSV vs LABELS.md agreement check.
        expected_live = {(p, v, c) for (p, v), cves in OSV_LABELS.items()
                         for c in cves}
        live_labelled = {(t["package"], t["version"], t["cve"])
                         for t in triples
                         if (t["package"], t["version"]) in OSV_LABELS}
        labels_agree = (expected_live == live_labelled)

        raw = load(f"raw-{repo}.json")
        full1 = load(f"full-{repo}-run1.json")
        # Reachability labels come from the full (AB-3) run, keyed by
        # (scanner, rule, file, line); reused for every ranking so the
        # NDCG gain of an item does not depend on the configuration.
        reach_map = {(f["scanner"], f["rule_id"], f.get("file_path"),
                      f.get("line_start")): f.get("reachability")
                     for f in full1}
        # Risk scores likewise (AB-3 scores) for tie-breaking only.
        score_map = {(f["scanner"], f["rule_id"], f.get("file_path"),
                      f.get("line_start")): f.get("risk_score")
                     for f in full1}

        def enrich(items: list[dict]) -> list[dict]:
            out = []
            for f in items:
                g = dict(f)
                key = (f["scanner"], f["rule_id"], f.get("file_path"),
                       f.get("line_start"))
                g["reachability"] = reach_map.get(key) or "possibly-reachable"
                # Keep the item's own risk score when present (AB-1/AB-3
                # dumps); fill the AB-3 score only for tie-breaking in
                # severity-ranked configs (BL-4/AB-0/raw), which have none.
                if "risk_score" not in g or g.get("risk_score") is None:
                    g["risk_score"] = score_map.get(key)
                g["_row"] = classify(f, repo, live_triples)[1]
                out.append(g)
            return out

        def sev_rank(items: list[dict]) -> list[dict]:
            return sorted(items, key=lambda d: -SEV_RANK.get(d["severity"], 0))

        configs: dict = {}
        # BL-5 / AB-3: full pipeline run 1, risk-score order (as stored).
        bl5 = enrich(full1)
        bl5_sorted = sorted(bl5, key=lambda d: (-(d.get("risk_score")
                                                  if d.get("risk_score") is not None else -1)))
        configs["BL-5/AB-3"] = {"items": bl5_sorted,
                                "metrics": class_metrics(full1, repo, live_triples)}
        # AB-0: raw findings, severity-ranked.
        ab0 = enrich(raw)
        configs["AB-0"] = {"items": sev_rank(ab0),
                           "metrics": class_metrics(raw, repo, live_triples)}
        # AB-1/AB-2/AB-3 from the ablation dumps.
        for cfg in ("AB-1", "AB-2", "AB-3"):
            items = enrich(load(f"ablation-{cfg}-{repo}.json"))
            if cfg in ("AB-1", "AB-3"):
                items = sorted(items, key=lambda d: (-(d.get("risk_score")
                                                       if d.get("risk_score") is not None else -1)))
            else:
                items = sev_rank(items)
            configs[cfg] = {"items": items,
                            "metrics": class_metrics(
                                load(f"ablation-{cfg}-{repo}.json"), repo, live_triples)}
        # BL-1 (semgrep incl. config checks? No: BL-1 is Semgrep alone;
        # config findings are stored under scanner semgrep, so split by
        # rule prefix: vulnscope.* + registry rules vs config/*).
        bl1_raw = [f for f in load(f"baseline-semgrep-{repo}.json")]
        configs["BL-1"] = {"items": sev_rank(enrich(bl1_raw)),
                           "metrics": class_metrics(bl1_raw, repo, live_triples)}
        bl2_raw = load(f"baseline-osv-{repo}.json")
        configs["BL-2"] = {"items": sev_rank(enrich(bl2_raw)),
                           "metrics": class_metrics(bl2_raw, repo, live_triples)}
        configs["BL-3"] = {"items": list(configs["BL-2"]["items"]),
                           "metrics": configs["BL-2"]["metrics"]}  # Dependabot-equivalent presentation
        bl4_raw = (load(f"baseline-semgrep-{repo}.json")
                   + load(f"baseline-gitleaks-{repo}.json")
                   + load(f"baseline-osv-{repo}.json")
                   + load(f"baseline-config-{repo}.json"))
        configs["BL-4"] = {"items": sev_rank(enrich(bl4_raw)),
                           "metrics": class_metrics(bl4_raw, repo, live_triples)}

        # Sanity: AB-0 must agree with BL-4 (same raw findings, same
        # severity ranking). Exact tie order is NOT required: two
        # equal-severity Gitleaks findings swap order between runs
        # (Gitleaks report order varies), so compare the finding
        # multiset and the severity sequence of the ranking.
        def sig(items):
            return [(f["scanner"], f["rule_id"], f.get("file_path"),
                     f.get("line_start")) for f in items]
        ab0_items = configs["AB-0"]["items"]
        bl4_items = configs["BL-4"]["items"]
        ab0_agrees_bl4 = (
            sorted(sig(ab0_items)) == sorted(sig(bl4_items))
            and [SEV_RANK.get(f["severity"], 0) for f in ab0_items]
            == [SEV_RANK.get(f["severity"], 0) for f in bl4_items])

        # Per-config NDCG + reachable-critical + triage.
        for name, c in configs.items():
            c["ndcg10"] = ndcg(c["items"])
            by_key = {(f["scanner"], f["rule_id"], f.get("file_path")): f
                      for f in c["items"]}
            c["reach_crit"] = reachable_critical_top10(
                c["items"], by_key, live_cvss) if repo == "vuln-app" else None
            c["triage_items"] = len(c["items"])
            c["top10"] = [(f["scanner"], f["rule_id"], f["severity"],
                           f.get("reachability"), f.get("risk_score"))
                          for f in c["items"][:10]]
            del c["items"]

        # Dependency FPR: TN = SBOM packages with no live advisory.
        vuln_pkgs = {(t["package"], t["version"]) for t in triples}
        tn = sum(1 for d in sbom if (d["name"], d["version"]) not in vuln_pkgs)
        dep_fp_bl5 = configs["BL-5/AB-3"]["metrics"]["dependency"]["fp"]
        dep_fp_bl2 = configs["BL-2"]["metrics"]["dependency"]["fp"]
        dep_fpr = {
            "tn_non_vulnerable_pinned": tn,
            "vulnscope_fp": dep_fp_bl5,
            "bl2_fp": dep_fp_bl2,
            "vulnscope_fpr": round(dep_fp_bl5 / (dep_fp_bl5 + tn), 4) if tn + dep_fp_bl5 else None,
            "bl2_fpr": round(dep_fp_bl2 / (dep_fp_bl2 + tn), 4) if tn + dep_fp_bl2 else None,
        }

        # Scan times (full pipeline medians from run-log).
        durs = sorted(r["duration_seconds"] for r in run_log["repos"][repo]["runs"])
        med = durs[len(durs) // 2]
        base_med = {e: v["median_seconds"]
                    for e, v in run_log["baselines"][repo].items()}

        results["repos"][repo] = {
            "sbom_packages": len(sbom),
            "live_osv_triples": len(triples),
            "labels_vs_live_agree": labels_agree,
            "expected_labelled_triples": sorted(expected_live) if repo == "vuln-app" else [],
            "live_labelled_triples": sorted(live_labelled) if repo == "vuln-app" else [],
            "ab0_agrees_bl4": ab0_agrees_bl4,
            "configs": configs,
            "dependency_fpr": dep_fpr,
            "scan_time_full_median_s": med,
            "scan_time_full_range_s": [durs[0], durs[-1]],
            "scan_time_baseline_medians_s": base_med,
        }
        print(f"== {repo}: full median {med}s range {durs}; "
              f"BL-5 findings {configs['BL-5/AB-3']['triage_items']}, "
              f"BL-4 {configs['BL-4']['triage_items']}, "
              f"NDCG BL-5 {configs['BL-5/AB-3']['ndcg10']} vs "
              f"BL-4 {configs['BL-4']['ndcg10']}")

    # ---- H1-H6 verdicts (vuln-app is the only repo with labels) --------
    v = results["repos"]["vuln-app"]["configs"]
    b5, b4 = v["BL-5/AB-3"], v["BL-4"]
    rc = b5["reach_crit"]
    h1_pct_ok = (rc["pct"] is not None and rc["pct"] >= 70)
    h1_ndcg_ok = b5["ndcg10"] > b4["ndcg10"]
    if rc["n"] == 0:
        h1 = "inconclusive"
        h1_why = "No reachable-critical labelled item exists in this benchmark (no labelled item is both critical and frozen-reachable), so the 70% target has no denominator."
    elif h1_pct_ok and h1_ndcg_ok:
        h1 = "supported"
        h1_why = f"{rc['pct']}% of reachable-critical in top 10 (>=70%) and NDCG@10 {b5['ndcg10']} > BL-4 {b4['ndcg10']}."
    else:
        h1 = "not supported"
        h1_why = (f"Reachable-critical in top 10: {rc['pct']}% (target >=70%); "
                  f"NDCG@10 VulnScope {b5['ndcg10']} vs BL-4 {b4['ndcg10']}.")
    triage_cut = (1 - b5["triage_items"] / b4["triage_items"]) * 100 if b4["triage_items"] else 0.0
    rows_b5 = set(b5["metrics"]["distinct_rows_covered"])
    rows_b4 = set(b4["metrics"]["distinct_rows_covered"])
    recall_b5 = len(rows_b5) / 10 * 100
    recall_b4 = len(rows_b4) / 10 * 100
    if triage_cut >= 20 and abs(recall_b5 - recall_b4) <= 5:
        h2 = "supported"
    elif triage_cut >= 20:
        h2 = "not supported"
    else:
        h2 = "not supported"
    h2_why = (f"Triage items {b4['triage_items']} -> {b5['triage_items']} "
              f"({triage_cut:.1f}% fewer, target >=20%); distinct-problem recall "
              f"{recall_b5:.0f}% vs ungrouped {recall_b4:.0f}% "
              f"(rows {sorted(rows_b5)} vs {sorted(rows_b4)}).")
    reach_rows_b5 = rows_b5 & REACHABLE_ROWS
    h3_recall = len(reach_rows_b5) / len(REACHABLE_ROWS) * 100
    h3 = "supported" if h3_recall >= 90 else "not supported"
    h3_why = (f"Recall on the frozen-reachable subset (rows 1-6): "
              f"{len(reach_rows_b5)}/6 = {h3_recall:.0f}% (target >=90%). "
              f"Reachability only labels findings; the pipeline drops none.")
    fpr_v = results["repos"]["vuln-app"]["dependency_fpr"]
    fpr_diff = None
    if fpr_v["vulnscope_fpr"] is not None and fpr_v["bl2_fpr"] is not None:
        fpr_diff = (fpr_v["bl2_fpr"] - fpr_v["vulnscope_fpr"]) * 100
    h4 = "not supported"
    h4_why = ("No corroboration-based suppression exists in the pipeline: "
              "confidence only feeds the risk score; no finding is filtered. "
              f"Dependency FPR VulnScope {fpr_v['vulnscope_fpr']} vs BL-2 "
              f"{fpr_v['bl2_fpr']} (difference "
              f"{fpr_diff if fpr_diff is None else round(fpr_diff, 1)} pp, "
              "target >=15 pp lower with recall loss <5 pp).")
    med = results["repos"]["vuln-app"]["scan_time_full_median_s"]
    h5 = "supported" if med < 300 else "not supported"
    h5_why = f"Median full-pipeline scan {med}s per repo (H5 <300s; NFR-05 <600s)."
    best_single = max(v["BL-1"]["ndcg10"], v["BL-2"]["ndcg10"], v["BL-4"]["ndcg10"])
    h6_ndcg_ok = b5["ndcg10"] >= best_single
    h6 = ("supported" if (h6_ndcg_ok and triage_cut >= 20
                          and abs(recall_b5 - recall_b4) <= 5)
          else "not supported")
    h6_why = (f"NDCG@10 VulnScope {b5['ndcg10']} vs best single-tool baseline "
              f"{best_single}; triage cut {triage_cut:.1f}% at distinct-problem "
              f"recall {recall_b5:.0f}% vs {recall_b4:.0f}% ungrouped.")
    results["hypotheses"] = {
        "H1": {"verdict": h1, "why": h1_why},
        "H2": {"verdict": h2, "why": h2_why},
        "H3": {"verdict": h3, "why": h3_why},
        "H4": {"verdict": h4, "why": h4_why},
        "H5": {"verdict": h5, "why": h5_why},
        "H6": {"verdict": h6, "why": h6_why},
    }
    for h, d in results["hypotheses"].items():
        print(f"{h}: {d['verdict']} — {d['why']}")
    (OUT / "metrics.json").write_text(json.dumps(results, indent=2, sort_keys=True))
    print("wrote metrics.json")


if __name__ == "__main__":
    main()
