# SQL Injection Traffic Analyzer

A defensive security research tool for analyzing HTTP traffic to detect, classify,
and report on SQL Injection attack patterns. Built to support the **SQL Injection
Traffic Analysis** research project: HTTP traffic capture → payload analysis →
attack pattern study → security report.

> **Scope note:** This tool performs *detection and classification only*. It does
> not generate, execute, or validate SQL injection exploits. It is intended for
> blue-team / detection-engineering research — e.g. building WAF rules, IDS
> signatures, or studying attacker technique distribution in already-captured,
> authorized traffic (lab/honeypot data, public labeled datasets, or your own
> authorized logs).

## What it does

1. **Loads HTTP traffic** from common formats: Apache/Nginx combined access logs,
   CSV exports, JSON, or JSON Lines.
2. **Extracts attacker-controllable strings** from each request (query params,
   body params, URL path).
3. **Classifies each string** against a library of known SQLi technique
   *signatures* (tautology, UNION-based, error-based, boolean/time-based blind,
   stacked queries, comment-based evasion, encoding obfuscation, schema
   recon, generic metacharacter abuse) — see `src/patterns.py`.
4. **Scores and ranks** flagged requests by composite risk score (0–10).
5. **Generates a Markdown security report** with an executive summary,
   technique breakdown, top offending source IPs, notable findings table, and
   concrete detection/mitigation recommendations.

## Project structure

```
sqli-traffic-analyzer/
├── src/
│   ├── main.py        # CLI entry point
│   ├── log_parser.py  # Traffic format parsing (combined log / csv / json / jsonl)
│   ├── patterns.py    # Technique signature library + classifier
│   ├── analyzer.py     # Analysis pipeline (load -> scan -> aggregate)
│   └── report.py       # Markdown security report generator
├── sample_data/
│   └── sample_traffic.csv   # Synthetic example traffic (mixed legit + attack)
└── reports/             # Output reports land here
```

## Usage

```bash
cd src
python3 main.py <traffic_file> [--out reports/security_report.md] [--json]
```

**Example (using the included sample data):**

```bash
python3 main.py ../sample_data/sample_traffic.csv --out ../reports/security_report.md --json
```

This prints a console summary, writes a Markdown report, and (with `--json`)
also writes the raw structured findings as JSON for further analysis
(e.g. feeding into a notebook for charts).

## Supported input formats

| Extension | Format |
|---|---|
| (none) / `.log` | Apache/Nginx "combined" access log |
| `.csv` | CSV with columns like `url`, `query`, `body`, `src_ip`, `method`, `status`, `user_agent` (flexible naming) |
| `.json` | JSON array of request objects |
| `.jsonl` / `.ndjson` | JSON Lines, one request object per line |

If you have a `.pcap` or `.har` capture, export it to one of the above formats
first (e.g. `tshark -T fields ...` or a HAR→CSV converter) — this keeps the
tool dependency-light and format-agnostic.

## Extending the technique library

Add new technique families or tighten existing signatures in
`src/patterns.py` under `TECHNIQUE_SIGNATURES`. Each entry needs:

```python
"technique_name": {
    "description": "...",
    "patterns": [r"regex1", r"regex2"],
    "weight": 1-10,  # contribution to composite risk score
}
```

## Where to get traffic to analyze

For ethical, ready-to-use data:
- **Public labeled datasets**: CSIC 2010 HTTP dataset, or other published
  SQLi-labeled HTTP traffic sets.
- **Your own honeypot/lab traffic**: tools like a WAF in logging-only mode,
  or a deliberately vulnerable test app (e.g. OWASP Juice Shop / DVWA) in an
  isolated lab, generating logs you're authorized to study.
- **Authorized production logs**: only with explicit organizational sign-off
  and appropriate data-handling controls.

## Limitations

- Signature/heuristic-based, not a full SQL parser — expect some false
  positives on legitimate input that happens to contain SQL-like syntax.
- Does not decode every possible obfuscation technique; extend `patterns.py`
  encoding signatures as needed for your traffic.
- Does not replay or validate exploitability — purely passive classification.
