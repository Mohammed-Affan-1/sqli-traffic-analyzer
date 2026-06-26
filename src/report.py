"""
report.py
---------
Generates a Markdown security report from analysis results, suitable for
sharing with a blue team / detection engineering audience.
"""

from patterns import TECHNIQUE_SIGNATURES


def _risk_band(score: int) -> str:
    if score >= 8:
        return "Critical"
    if score >= 5:
        return "High"
    if score >= 3:
        return "Medium"
    return "Low"


def generate_markdown_report(analysis: dict) -> str:
    total = analysis["total_requests"]
    flagged = analysis["flagged_requests"]
    pct = (flagged / total * 100) if total else 0

    md = []
    md.append("# SQL Injection Traffic Analysis — Security Report")
    md.append("")
    md.append(f"**Source file:** `{analysis['source_file']}`  ")
    md.append(f"**Generated:** {analysis['analyzed_at']}  ")
    md.append("")
    md.append("## 1. Executive Summary")
    md.append("")
    md.append(
        f"Out of **{total}** HTTP requests analyzed, **{flagged}** "
        f"({pct:.1f}%) matched one or more known SQL Injection technique "
        f"signatures. This report breaks down the techniques observed, "
        f"the most active source IPs, and recommended detection/mitigation "
        f"actions. No exploit payloads are reproduced in full in this "
        f"report; matched substrings are shown only as short structural "
        f"excerpts for detection-engineering purposes."
    )
    md.append("")

    md.append("## 2. Technique Breakdown")
    md.append("")
    md.append("| Technique | Hits | Description |")
    md.append("|---|---|---|")
    if analysis["technique_counter"]:
        for name, count in analysis["technique_counter"].most_common():
            desc = TECHNIQUE_SIGNATURES[name]["description"]
            md.append(f"| {name.replace('_', ' ').title()} | {count} | {desc} |")
    else:
        md.append("| _None detected_ | 0 | No technique signatures matched |")
    md.append("")

    md.append("## 3. Top Source IPs")
    md.append("")
    if analysis["src_ip_counter"]:
        md.append("| Source IP | Flagged Requests |")
        md.append("|---|---|")
        for ip, count in analysis["src_ip_counter"].most_common(10):
            md.append(f"| {ip} | {count} |")
    else:
        md.append("_No source IP data available in this dataset._")
    md.append("")

    md.append("## 4. Notable Findings")
    md.append("")
    md.append(
        "The following are the highest-risk flagged requests "
        "(sorted by composite signature score, 0-10 scale). Matched "
        "excerpts are truncated/structural, not full reproduced payloads."
    )
    md.append("")
    top_findings = analysis["findings"][:15]
    if top_findings:
        md.append("| Risk | Score | Source IP | Method | URL | Techniques |")
        md.append("|---|---|---|---|---|---|")
        for f in top_findings:
            techniques = ", ".join(t.replace("_", " ") for t in f["techniques"])
            url_short = (f["url"][:60] + "…") if len(f["url"]) > 60 else f["url"]
            md.append(
                f"| {_risk_band(f['score'])} | {f['score']} | {f['src_ip'] or 'n/a'} "
                f"| {f['method'] or 'n/a'} | `{url_short}` | {techniques} |"
            )
    else:
        md.append("_No suspicious requests found in this dataset._")
    md.append("")

    md.append("## 5. Detection & Mitigation Recommendations")
    md.append("")
    recs = []
    if "stacked_queries" in analysis["technique_counter"]:
        recs.append(
            "- **Stacked queries observed** — ensure the application driver/DB "
            "config disables multi-statement execution where not explicitly needed."
        )
    if "union_based" in analysis["technique_counter"]:
        recs.append(
            "- **UNION-based attempts observed** — verify all dynamic queries use "
            "parameterized statements/prepared statements rather than string "
            "concatenation; UNION-based attacks are a strong signal of raw query building."
        )
    if "time_based_blind" in analysis["technique_counter"] or "boolean_blind" in analysis["technique_counter"]:
        recs.append(
            "- **Blind injection probing observed** — add response-time and "
            "response-pattern anomaly monitoring; blind techniques often evade "
            "simple error-message-based detection."
        )
    if "encoding_obfuscation" in analysis["technique_counter"]:
        recs.append(
            "- **Obfuscated/encoded payloads observed** — ensure WAF/IDS rules "
            "normalize/decode input (URL, hex, unicode) before pattern matching, "
            "since raw-string signatures alone will miss these."
        )
    if "info_gathering" in analysis["technique_counter"]:
        recs.append(
            "- **Schema/recon probing observed** — restrict DB error verbosity in "
            "production and apply least-privilege DB accounts to limit damage from "
            "successful enumeration."
        )
    recs.append(
        "- **General**: enforce parameterized queries/ORMs everywhere, apply "
        "input validation/allow-lists at the application layer, and keep WAF "
        "signatures updated against the technique families observed above."
    )
    md.extend(recs)
    md.append("")

    md.append("## 6. Methodology & Limitations")
    md.append("")
    md.append(
        "- Detection is signature/heuristic-based (regex over technique families), "
        "not a full SQL parser — results should be validated, not treated as ground truth.\n"
        "- False positives are possible for legitimate input containing SQL-like "
        "syntax (e.g. a search field that happens to contain the word 'select').\n"
        "- This tool does not execute, replay, or validate exploitability of any "
        "payload; it performs static pattern classification only.\n"
        "- Coverage is limited to the technique families defined in `patterns.py`; "
        "extend that file to widen coverage for your environment."
    )
    md.append("")

    return "\n".join(md)
