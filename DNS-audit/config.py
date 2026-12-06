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
SPF_LOOKUP_LIMIT = SPF_MAX_LOOKUPS

# ---------- CNAME ----------
CNAME_MAX_DEPTH = 10

# ---------- Redirect / HTTP (used by modules/redirect_checks.py) ----------
MAX_REDIRECTS = 10
REDIRECT_CONNECT_TIMEOUT = 5.0
REDIRECT_READ_TIMEOUT = 8.0
REDIRECT_MAX_BODY_BYTES = 64 * 1024          # read at most 64 KiB per hop
REDIRECT_MAX_HOPS = MAX_REDIRECTS
HTTP_USER_AGENT = "DNSAuditToolkit/2.0 (authorized-scan)"

# ---------- Phase 2: record enumeration ----------
ENUM_CORE_RECORDS = [
    "A", "AAAA", "CNAME", "MX", "NS", "SOA", "TXT", "CAA", "DNAME",
]
ENUM_SERVICE_RECORDS = [
    "SRV", "NAPTR", "SVCB", "HTTPS", "URI",
]
ENUM_DNSSEC_RECORDS = [
    "DNSKEY", "DS", "RRSIG", "NSEC", "NSEC3", "NSEC3PARAM",
    "CDS", "CDNSKEY", "CSYNC",
]
ENUM_AUTH_RECORDS = [
    "SSHFP", "TLSA", "CERT", "OPENPGPKEY", "SMIMEA",
]
ENUM_MISC_RECORDS = [
    "HINFO", "LOC", "RP", "AFSDB", "KX", "IPSECKEY", "HIP",
    "EUI48", "EUI64", "ZONEMD",
]
ENUM_ALL_RECORDS = (
    ENUM_CORE_RECORDS + ENUM_SERVICE_RECORDS + ENUM_DNSSEC_RECORDS
    + ENUM_AUTH_RECORDS + ENUM_MISC_RECORDS
)
ENUM_MAX_RTYPE_QUERIES = 60

# ---------- Phase 3: Subdomain Enumeration ----------
SUBDOMAIN_WORDLIST_PATH = None          # Path to wordlist file (None = use default short list)
SUBDOMAIN_MAX_QUERIES = 500
SUBDOMAIN_WORKERS = 16
SUBDOMAIN_WILDCARD_PROBES = 3

DEFAULT_SUBDOMAIN_WORDLIST = [
    "www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2",
    "smtp", "secure", "vpn", "api", "dev", "staging", "portal", "admin",
    "test", "support", "shop", "cdn", "app", "m", "docs", "status"
]

# ---------- Phase 3: Zone Transfers (AXFR) ----------
AXFR_MAX_RECORDS = 5000
AXFR_MAX_BYTES = 10 * 1024 * 1024
AXFR_TIMEOUT = 15.0

# ---------- Phase v2.1: Active check toggles ----------
ENABLE_SUBDOMAINS_BY_DEFAULT = False
ENABLE_AXFR_BY_DEFAULT = False

# ---------- Phase 6: Historical Scan Comparison ----------
# Directory where JSON scan results are stored for diffing
HISTORY_DIR = os.path.join(BASE_DIR, ".dns-audit-history")

# ---------- Phase 7: Advanced Reporting ----------
# Available: "html", "json", "csv", "pdf"
DEFAULT_REPORT_FORMATS = ["html", "json", "csv", "pdf"]