"""
log_parser.py
-------------
Parses HTTP traffic captures into a normalized list of request records for
analysis. Supports:
  - Apache/Nginx "combined" access log format
  - CSV exports (e.g. from a dataset) with flexible column names
  - JSON Lines (one JSON object per request)
  - Raw pcap/HAR is intentionally NOT handled here directly -- export to one
    of the above first (e.g. `tshark -T fields` or HAR->CSV) to keep this
    tool dependency-light.

Each normalized record looks like:
{
    "timestamp": str,
    "src_ip": str,
    "method": str,
    "url": str,
    "query_string": str,
    "body": str,
    "status": str,
    "user_agent": str,
    "raw": str,
}
"""

import csv
import json
import re
from urllib.parse import urlparse, parse_qs, unquote

COMBINED_LOG_RE = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<url>\S+) \S+" '
    r'(?P<status>\d+) \S+ "[^"]*" "(?P<ua>[^"]*)"'
)


def _extract_query_and_body(url, body=""):
    parsed = urlparse(url)
    qs = parsed.query or ""
    return qs, body


def parse_combined_log(path):
    records = []
    with open(path, "r", errors="ignore") as f:
        for line in f:
            m = COMBINED_LOG_RE.search(line)
            if not m:
                continue
            url = m.group("url")
            qs, body = _extract_query_and_body(url)
            records.append({
                "timestamp": m.group("time"),
                "src_ip": m.group("ip"),
                "method": m.group("method"),
                "url": url,
                "query_string": unquote(qs),
                "body": body,
                "status": m.group("status"),
                "user_agent": m.group("ua"),
                "raw": line.strip(),
            })
    return records


def parse_csv(path):
    records = []
    with open(path, "r", newline="", errors="ignore") as f:
        reader = csv.DictReader(f)
        # normalize header names we recognize, case-insensitively
        fieldmap = {k.lower().strip(): k for k in reader.fieldnames or []}

        def get(row, *names, default=""):
            for n in names:
                key = fieldmap.get(n)
                if key and row.get(key):
                    return row[key]
            return default

        for row in reader:
            url = get(row, "url", "path", "request_url", default="")
            qs = get(row, "query", "query_string", "params", default="")
            body = get(row, "body", "payload", "post_data", default="")
            if not qs and url:
                qs, _ = _extract_query_and_body(url)
            records.append({
                "timestamp": get(row, "timestamp", "time", "date"),
                "src_ip": get(row, "src_ip", "ip", "source_ip", "remote_addr"),
                "method": get(row, "method", "http_method", default="GET"),
                "url": url,
                "query_string": unquote(qs) if qs else "",
                "body": unquote(body) if body else "",
                "status": get(row, "status", "status_code"),
                "user_agent": get(row, "user_agent", "ua"),
                "raw": json.dumps(row),
            })
    return records


def parse_jsonl(path):
    records = []
    with open(path, "r", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            url = obj.get("url") or obj.get("path", "")
            qs = obj.get("query_string") or obj.get("query", "")
            if not qs and url:
                qs, _ = _extract_query_and_body(url)
            records.append({
                "timestamp": obj.get("timestamp") or obj.get("time", ""),
                "src_ip": obj.get("src_ip") or obj.get("ip", ""),
                "method": obj.get("method", "GET"),
                "url": url,
                "query_string": unquote(qs) if isinstance(qs, str) else "",
                "body": obj.get("body", ""),
                "status": str(obj.get("status", "")),
                "user_agent": obj.get("user_agent", ""),
                "raw": line,
            })
    return records


def load_traffic(path):
    """
    Auto-detect format by extension and parse accordingly.
    Returns a list of normalized request-record dicts.
    """
    lower = path.lower()
    if lower.endswith(".csv"):
        return parse_csv(path)
    elif lower.endswith((".jsonl", ".ndjson")):
        return parse_jsonl(path)
    elif lower.endswith(".json"):
        # treat as a JSON array of objects
        with open(path, "r", errors="ignore") as f:
            data = json.load(f)
        out = []
        for obj in data:
            url = obj.get("url") or obj.get("path", "")
            qs = obj.get("query_string") or obj.get("query", "")
            if not qs and url:
                qs, _ = _extract_query_and_body(url)
            out.append({
                "timestamp": obj.get("timestamp") or obj.get("time", ""),
                "src_ip": obj.get("src_ip") or obj.get("ip", ""),
                "method": obj.get("method", "GET"),
                "url": url,
                "query_string": unquote(qs) if isinstance(qs, str) else "",
                "body": obj.get("body", ""),
                "status": str(obj.get("status", "")),
                "user_agent": obj.get("user_agent", ""),
                "raw": json.dumps(obj),
            })
        return out
    else:
        # default: assume Apache/Nginx combined log format
        return parse_combined_log(path)


def extract_candidate_strings(record):
    """
    Pull out all attacker-controllable strings worth scanning from a record:
    query string params, body params, and the raw URL path.
    """
    candidates = []

    if record.get("query_string"):
        candidates.append(record["query_string"])
        try:
            for k, vals in parse_qs(record["query_string"]).items():
                candidates.extend(vals)
        except Exception:
            pass

    if record.get("body"):
        candidates.append(record["body"])
        try:
            for k, vals in parse_qs(record["body"]).items():
                candidates.extend(vals)
        except Exception:
            pass

    if record.get("url"):
        candidates.append(record["url"])

    return [c for c in candidates if c]
