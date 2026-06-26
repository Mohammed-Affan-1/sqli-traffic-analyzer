"""
patterns.py
-----------
Defensive pattern library for classifying SQL Injection technique *families*
observed in HTTP traffic. This module contains no exploit payloads of its
own — it contains regex *signatures* used to recognize known attack
categories in captured/log data, for detection-engineering and research
purposes (e.g. building WAF rules, SIEM alerts, IDS signatures).

Each entry maps a technique family -> (description, list of regex patterns,
severity weight). Patterns are intentionally generic (structural, not
copy-paste payloads) so the tool works against a wide range of real-world
inputs without itself being a payload generator.
"""

import re

# severity weight: relative contribution to the overall risk score (0-10)
TECHNIQUE_SIGNATURES = {
    "tautology": {
        "description": "Boolean tautology / always-true conditions (e.g. OR 1=1 style logic)",
        "patterns": [
            r"(\bor\b|\band\b)\s+[\w'\"]+\s*=\s*[\w'\"]+",
            r"['\"]\s*(or|and)\s*['\"]?\s*\d+\s*=\s*\d+",
        ],
        "weight": 3,
    },
    "union_based": {
        "description": "UNION-based injection used to append attacker-controlled result sets",
        "patterns": [
            r"\bunion\b\s+(\ball\b\s+)?\bselect\b",
        ],
        "weight": 5,
    },
    "error_based": {
        "description": "Error-based injection probing for verbose DB error disclosure",
        "patterns": [
            r"\b(extractvalue|updatexml|xmltype|convert)\s*\(",
            r"\bcast\s*\(.+\bas\b",
        ],
        "weight": 4,
    },
    "boolean_blind": {
        "description": "Boolean-based blind injection (true/false response differential)",
        "patterns": [
            r"\b(and|or)\b\s+\d+\s*[<>=!]+\s*\d+\s*--",
            r"\bif\s*\(\s*\d+\s*[<>=]+\s*\d+",
        ],
        "weight": 4,
    },
    "time_based_blind": {
        "description": "Time-based blind injection using delay functions to infer truth values",
        "patterns": [
            r"\bsleep\s*\(\s*\d+\s*\)",
            r"\bwaitfor\s+delay\b",
            r"\bbenchmark\s*\(",
            r"\bpg_sleep\s*\(",
        ],
        "weight": 5,
    },
    "stacked_queries": {
        "description": "Stacked/batched queries (multiple statements separated by semicolons)",
        "patterns": [
            r";\s*(drop|insert|update|delete|exec|alter)\b",
        ],
        "weight": 6,
    },
    "comment_evasion": {
        "description": "Inline comment usage to break up keywords or terminate queries early (WAF evasion)",
        "patterns": [
            r"/\*.*?\*/",
            r"--\s",
            r"#\s*$",
        ],
        "weight": 2,
    },
    "encoding_obfuscation": {
        "description": "Encoded or obfuscated payload content (URL/hex/unicode encoding of SQL syntax)",
        "patterns": [
            r"%27|%22|%2D%2D|%23",            # encoded quotes, double-dash, hash
            r"0x[0-9a-f]{6,}",                  # long hex literals
            r"char\s*\(\s*\d+(\s*,\s*\d+)*\)",  # CHAR() concatenation tricks
        ],
        "weight": 3,
    },
    "info_gathering": {
        "description": "Database/schema reconnaissance (information_schema, version, user enumeration)",
        "patterns": [
            r"information_schema",
            r"\b(table_name|column_name|table_schema)\b",
            r"@@version|version\s*\(\s*\)",
            r"\bcurrent_user\b|\buser\s*\(\s*\)",
        ],
        "weight": 3,
    },
    "generic_metachar": {
        "description": "Raw SQL metacharacters present in input that shouldn't normally contain them",
        "patterns": [
            r"['\"]\s*;\s*['\"]?",
            r"['\"]\s*\+\s*['\"]?",
        ],
        "weight": 1,
    },
}

# Pre-compile for performance
_COMPILED = {
    name: [re.compile(p, re.IGNORECASE | re.DOTALL) for p in spec["patterns"]]
    for name, spec in TECHNIQUE_SIGNATURES.items()
}


def classify_payload(payload: str):
    """
    Classify a single payload string against known technique signatures.

    Returns a dict: {
        "matches": [technique_name, ...],
        "score": int,
        "details": {technique_name: [matched_substrings]}
    }
    """
    if not payload:
        return {"matches": [], "score": 0, "details": {}}

    matches = []
    details = {}
    score = 0

    for name, compiled_patterns in _COMPILED.items():
        found = []
        for pat in compiled_patterns:
            for m in pat.finditer(payload):
                found.append(m.group(0))
        if found:
            matches.append(name)
            details[name] = found[:5]  # cap stored examples per technique
            score += TECHNIQUE_SIGNATURES[name]["weight"]

    return {"matches": matches, "score": min(score, 10), "details": details}


def describe(technique_name: str) -> str:
    spec = TECHNIQUE_SIGNATURES.get(technique_name)
    return spec["description"] if spec else "Unknown technique"
