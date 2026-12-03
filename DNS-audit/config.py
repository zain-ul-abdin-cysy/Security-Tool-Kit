"""Global configuration for the DNS Audit Toolkit."""

import os

# ---------- DNS ----------
DNS_TIMEOUT = 5
DNS_MAX_QUERIES = 400
MAX_PARALLEL_WORKERS = 8

# ---------- Covert channel thresholds ----------
MAX_TXT_SIZE = 2048
LONG_LABEL_THRESHOLD = 45
HIGH_ENTROPY_THRESHOLD = 3.5

# ---------- DKIM selectors ----------
DKIM_SELECTORS = [
    "default", "selector1", "selector2", "google", "k1",
    "s1", "s2", "mail", "dkim", "smtp", "sig1",
]

# ---------- Email security subdomains ----------
DMARC_SUBDOMAIN = "_dmarc"
MTA_STS_SUBDOMAIN = "_mta_sts"
TLS_RPT_SUBDOMAIN = "_smtp._tls"
BIMI_DEFAULT_SELECTOR = "default"

# ---------- Suspicious TLDs (informational) ----------
SUSPICIOUS_TLDS = {
    "zip", "mov", "tk", "ml", "ga", "cf", "gq", "work", "click",
    "link", "xyz", "top", "buzz", "loan", "quest",
}

# ---------- Reports ----------
REPORTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")
TEMPLATES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")

# ---------- Severity weights ----------
SEVERITY_WEIGHTS = {
    "Critical": 25,
    "High": 12,
    "Medium": 6,
    "Low": 2,
    "Informational": 0,
}

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]