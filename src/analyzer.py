"""
analyzer.py
-----------
Main analysis pipeline: load traffic -> scan candidate strings -> classify ->
aggregate statistics for the report.
"""

from collections import Counter, defaultdict
from datetime import datetime

from log_parser import load_traffic, extract_candidate_strings
from patterns import classify_payload, TECHNIQUE_SIGNATURES

# Below this score, a request is not flagged as suspicious at all.
FLAG_THRESHOLD = 2


def analyze_file(path):
    records = load_traffic(path)
    findings = []
    technique_counter = Counter()
    src_ip_counter = Counter()
    score_distribution = []

    for rec in records:
        candidates = extract_candidate_strings(rec)
        best = None
        for c in candidates:
            result = classify_payload(c)
            if result["score"] > 0 and (best is None or result["score"] > best["result"]["score"]):
                best = {"payload": c, "result": result}

        if best and best["result"]["score"] >= FLAG_THRESHOLD:
            for t in best["result"]["matches"]:
                technique_counter[t] += 1
            if rec.get("src_ip"):
                src_ip_counter[rec["src_ip"]] += 1
            score_distribution.append(best["result"]["score"])

            findings.append({
                "timestamp": rec.get("timestamp", ""),
                "src_ip": rec.get("src_ip", ""),
                "method": rec.get("method", ""),
                "url": rec.get("url", ""),
                "matched_payload": best["payload"],
                "techniques": best["result"]["matches"],
                "details": best["result"]["details"],
                "score": best["result"]["score"],
            })

    return {
        "total_requests": len(records),
        "flagged_requests": len(findings),
        "findings": sorted(findings, key=lambda f: -f["score"]),
        "technique_counter": technique_counter,
        "src_ip_counter": src_ip_counter,
        "score_distribution": score_distribution,
        "analyzed_at": datetime.utcnow().isoformat() + "Z",
        "source_file": path,
    }


def summarize(analysis: dict) -> str:
    total = analysis["total_requests"]
    flagged = analysis["flagged_requests"]
    pct = (flagged / total * 100) if total else 0

    lines = []
    lines.append(f"Total requests analyzed: {total}")
    lines.append(f"Flagged as suspicious (SQLi-pattern match): {flagged} ({pct:.1f}%)")
    lines.append("")
    lines.append("Technique frequency:")
    for name, count in analysis["technique_counter"].most_common():
        desc = TECHNIQUE_SIGNATURES[name]["description"]
        lines.append(f"  - {name}: {count} hits — {desc}")
    lines.append("")
    lines.append("Top source IPs by flagged request count:")
    for ip, count in analysis["src_ip_counter"].most_common(10):
        lines.append(f"  - {ip}: {count}")

    return "\n".join(lines)
