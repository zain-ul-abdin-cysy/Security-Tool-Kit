"""Global configuration for the DNS Audit Toolkit."""

import os

# ---------- DNS engine ----------
DNS_TIMEOUT = 5.0
DNS_LIFETIME = 8.0
DNS_RETRIES = 2
DNS_MAX_QUERIES = 400
DNS_CACHE_TTL = 300.0            # seconds
MAX_PARALLEL_WORKERS = 8
DEFAULT_RESOLVERS = None         # None -> use system resolver
DNS_UDP_PAYLOAD = 1232           # EDNS0 advertised payload size

# ---------- Covert channel thresholds ----------
MAX_TXT_SIZE = 2048
LONG_LABEL_THRESHOLD = 45
HIGH_ENTROPY_THRESHOLD = 3.5
TXT_ENTROPY_THRESHOLD = 4.5

# ---------- DKIM selectors ----------
DKIM_SELECTORS = [
    "default", "selector1", "selector2", "google", "k1",
    "s1", "s2", "mail", "dkim", "smtp", "sig1",
    "20230601", "20221208", "protonmail", "mailchimp",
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
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
TEMPLATES_DIR = os.path.join(BASE_DIR, "templates")

# ---------- Severity weights ----------
SEVERITY_WEIGHTS = {
    "Critical": 25,
    "High": 12,
    "Medium": 6,
    "Low": 2,
    "Informational": 0,
}

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]

CONFIDENCE_WEIGHT = {
    "High": 1.0,
    "Medium": 0.7,
    "Low": 0.4,
}

# ---------- SPF ----------
SPF_MAX_LOOKUPS = 10
SPF_MAX_RECURSION = 10