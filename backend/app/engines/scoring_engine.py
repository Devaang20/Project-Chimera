# Scoring engine (stand-in, Person 4 replaces score())

from .capabilities import CAPABILITY_LABELS


def _category_scores(evidence, reliability):
    best = {}
    for ev in evidence:
        s = ev["strength"] * reliability.get(ev["source"], 0.5)
        cat = ev["category"]
        if cat not in best or s > best[cat]["score"]:
            best[cat] = {"score": s, "evidence_ids": []}
        best[cat]["evidence_ids"].append(ev["evidence_id"])
    return best


def _risk(cats, weights):
    remaining = 1.0
    for cat, info in cats.items():
        remaining *= 1 - weights.get(cat, 0.5) * info["score"]
    return 1 - remaining


def _verdict(risk, confidence, coverage, cut):
    if risk >= cut["malicious_risk"] and confidence >= cut["malicious_confidence"]:
        return "MALICIOUS"
    if risk >= cut["suspicious_risk"]:
        return "SUSPICIOUS"
    if risk < cut["benign_risk"] and confidence >= cut["benign_confidence"] and coverage == "FULL":
        return "LIKELY_BENIGN"
    return "INCONCLUSIVE"


def score(static, events, evidence, run_result, runtime_caps, policy_body, policy_version, policy_hash, notes):
    weights = policy_body["category_weights"]
    reliability = policy_body["source_reliability"]
    cw = policy_body["confidence_weights"]
    cut = policy_body["cutoffs"]
    coverage = run_result.get("coverage", "FULL")
    coverage_factor = policy_body["coverage_factors"].get(coverage, run_result.get("coverage_factor", 0.5))

    static_caps = {}
    for imp in static.get("imports", []):
        if imp.get("capability"):
            static_caps.setdefault(imp["capability"], []).append(imp["func"])
    runtime_labels = {CAPABILITY_LABELS.get(k, k): v for k, v in runtime_caps.items()}

    can_vs_did = []
    for cap in sorted(set(static_caps) | set(runtime_labels)):
        s, d = cap in static_caps, cap in runtime_labels
        status = "confirmed" if s and d else ("dormant" if s else "hidden")
        can_vs_did.append({"capability": cap, "static": s, "dynamic": d, "status": status})

    hidden = [c["capability"] for c in can_vs_did if c["status"] == "hidden"]
    if hidden:
        evidence = evidence + [{
            "evidence_id": f"ev_{len(evidence) + 1}",
            "source": "rule",
            "source_ref": "HIDDEN_CAPABILITY@v1",
            "category": "packing",
            "strength": 0.6,
            "rule_confidence": 0.7,
            "event_ids": [eid for cap in hidden for eid in runtime_labels[cap][:3]],
            "static_refs": [],
        }]

    cats = _category_scores(evidence, reliability)
    risk = _risk(cats, weights)

    if evidence:
        dynamic_cats = {e["category"] for e in evidence if e["event_ids"]}
        static_cats = {e["category"] for e in evidence if e["static_refs"]}
        corroboration = len(dynamic_cats & static_cats) / len(cats) if cats else 1.0
        avg_rel = sum(reliability.get(e["source"], 0.5) for e in evidence) / len(evidence)
        avg_rule = sum(e["rule_confidence"] for e in evidence) / len(evidence)
    else:
        corroboration, avg_rel, avg_rule = 1.0, 0.8, 0.8
    confidence = coverage_factor * (cw["corroboration"] * corroboration + cw["reliability"] * avg_rel + cw["rule_confidence"] * avg_rule)

    verdict = _verdict(risk, confidence, coverage, cut)

    deciding = []
    for cat, info in cats.items():
        others = {k: v for k, v in cats.items() if k != cat}
        if _verdict(_risk(others, weights), confidence, coverage, cut) != verdict:
            deciding.extend(info["evidence_ids"])

    contacted = sorted({f"{e['details'].get('ip')}:{e['details'].get('port')}" for e in events if e.get("type") == "net.connect" and e.get("details")})
    contacted_ips = {c.split(":")[0] for c in contacted}
    blind_spots = [f"{c['capability']} capability present in the file but never used" for c in can_vs_did if c["status"] == "dormant"]
    blind_spots += [f"String {s['value']} was never contacted during the run" for s in static.get("strings", []) if s["kind"] in ("ip", "url") and s["value"] not in contacted_ips][:5]
    if coverage != "FULL":
        blind_spots.append(f"Run did not complete normally (coverage {coverage}); a clean result cannot be called benign")

    return {
        "verdict": verdict,
        "risk": round(risk, 2),
        "confidence": round(confidence, 2),
        "coverage": coverage,
        "policy_version": policy_version,
        "policy_hash": policy_hash,
        "why": sorted(
            [{"category": k, "score": round(v["score"], 2), "evidence_ids": v["evidence_ids"]} for k, v in cats.items()],
            key=lambda w: -w["score"],
        ),
        "matched_rules": sorted({e["source_ref"] for e in evidence if e["source"] == "rule"}),
        "can_vs_did": can_vs_did,
        "blind_spots": blind_spots,
        "deciding_evidence": deciding,
        "network": {"dns": [], "http": [], "ips": contacted},
        "notes": notes,
        "engine": "stand-in",
    }, evidence
