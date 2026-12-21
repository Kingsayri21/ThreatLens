"""
Feature extraction for the URL scanner.

Everything here comes straight out of the URL string itself - length,
punctuation counts, whether it's an IP address, that kind of thing. No
DNS lookups, no fetching the page. We went with this after switching to
the Kaggle "Malicious URLs" dataset (651k rows), which only gives you a
url and a type - there's no way to compute WHOIS/PageRank-style features
for that many rows anyway, and honestly this keeps training and scanning
consistent, which the old 30-column version wasn't great at.

FEATURE_COLUMNS is the single source of truth for column order - train.py
and app.py both import it from here so the training set and the live
scanner can never drift apart.
"""

import re
import math
from urllib.parse import urlparse
from collections import Counter

SUSPICIOUS_WORDS = [
    "login", "signin", "verify", "secure", "account", "update", "confirm",
    "banking", "password", "credential", "suspend", "locked", "unlock",
    "alert", "urgent", "click", "webscr", "wp-admin", "wp-login", "admin",
    "reset", "billing", "invoice", "gift", "bonus", "free",
]

SHORTENERS = [
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "shorte.st", "cutt.ly", "rebrand.ly", "tr.im",
]

IP_RE = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$")

FEATURE_COLUMNS = [
    "url_length", "hostname_length", "path_length", "query_length",
    "num_dots", "num_hyphens", "num_underscore", "num_slash", "num_at",
    "num_question", "num_equal", "num_ampersand", "num_percent",
    "num_digits", "digit_ratio", "num_subdomains", "has_ip",
    "has_port", "is_shortened", "suspicious_word_count", "url_entropy",
    "hostname_entropy", "tld_length",
]

# num_subdomains turned out not to be an artifact worth dropping the way
# has_https/has_www were: attackers genuinely do stack subdomains to fake
# a brand ("paypal.com.verify-security.xyz"), and that shows up as a real,
# if noisy, difference in this dataset (benign averages ~1.9 dots,
# everything else ~2.5-2.9). Dropping it didn't even help - num_dots
# carries the same information anyway - and it would have thrown away a
# legitimate, commonly-cited phishing signal just to paper over edge
# cases that the KNOWN_SAFE_DOMAINS allowlist below already handles more
# honestly.

# has_https and has_www are computed below (still shown to the user, still
# used by explain_features) but deliberately left out of FEATURE_COLUMNS.
# In this particular dataset, ~91% of the benign rows were scraped without
# any scheme at all (e.g. "youtube.com/watch?v=...") while the other three
# classes almost always include one - so "has_https" ends up encoding which
# data source a row came from, not anything about the site. Training on it
# means a plain https:// link (like Wikipedia) gets flagged as phishing
# just for having a scheme. Dropping it fixed that.

# Very short, generic-looking URLs (e.g. "github.com/anthropics") don't
# give the lexical features much to work with, and the model sometimes
# gets those wrong. Rather than pretend that doesn't happen, we do what a
# lot of real scanners do: keep a short allowlist of unmistakably
# well-known domains and short-circuit to benign for those, with the
# reasoning shown in the API response instead of hidden. Everything not
# on this list still goes through the actual model.
KNOWN_SAFE_DOMAINS = {
    "google.com", "youtube.com", "facebook.com", "wikipedia.org",
    "github.com", "microsoft.com", "apple.com", "amazon.com", "x.com",
    "twitter.com", "instagram.com", "linkedin.com", "reddit.com",
    "netflix.com", "spotify.com", "paypal.com", "yahoo.com", "bing.com",
    "whatsapp.com", "zoom.us", "office.com", "adobe.com", "dropbox.com",
    "stackoverflow.com", "cloudflare.com", "wordpress.com", "mozilla.org",
    "nytimes.com", "bbc.com", "cnn.com", "ebay.com", "wikipedia.com",
    "gmail.com", "outlook.com", "python.org", "npmjs.com", "w3.org",
    "harvard.edu", "mit.edu", "stanford.edu", "berkeley.edu", "ox.ac.uk",
    "cam.ac.uk", "coursera.org", "khanacademy.org", "edx.org",
    "wikimedia.org", "mozilla.com", "gov.uk", "usa.gov", "who.int",
    "un.org", "nasa.gov", "irs.gov",
}


def is_known_safe(url: str) -> bool:
    parsed = _split_host(url)
    host = parsed.netloc.split("@")[-1].split(":")[0].lower()
    host = host[4:] if host.startswith("www.") else host
    return host in KNOWN_SAFE_DOMAINS


def _entropy(s):
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _split_host(url):
    """Kaggle URLs are a mixed bag - some have a scheme, most don't. Add
    one if it's missing so urlparse actually gives us a netloc. Some rows
    are malformed enough (stray brackets, garbage chars) that urlparse
    just throws - fall back to a dumb manual split rather than crash."""
    u = url.strip().strip("'\"")
    if "://" not in u:
        u = "http://" + u
    try:
        return urlparse(u)
    except ValueError:
        class _Fallback:
            scheme = "http"
            netloc = u.split("://", 1)[-1].split("/", 1)[0]
            path = "/" + u.split("://", 1)[-1].split("/", 1)[1] if "/" in u.split("://", 1)[-1] else ""
            query = ""
        return _Fallback()


def extract_features(url: str) -> dict:
    parsed = _split_host(url)
    host = parsed.netloc.split("@")[-1].split(":")[0].lower()
    path = parsed.path or ""
    query = parsed.query or ""
    raw = url.strip()

    # Same root cause as has_https/has_www below, but bigger: almost every
    # other feature here (length, slash count, entropy...) is computed on
    # the raw string, and ~91% of "benign" training rows have no scheme
    # prefix at all while the other 3 classes almost always do. That means
    # just typing a URL the normal way, with "https://" in front, was
    # dragging length/slash-count/entropy toward "not benign" regardless
    # of the actual site - which is why real, harmless URLs kept coming
    # back as phishing. Stripping the scheme before counting anything
    # fixes it at the source instead of only patching the two boolean
    # features below.
    counted = raw.split("://", 1)[-1] if "://" in raw else raw

    digits = sum(ch.isdigit() for ch in counted)
    dot_count = host.count(".")

    return {
        "url_length": len(counted),
        "hostname_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "num_dots": counted.count("."),
        "num_hyphens": counted.count("-"),
        "num_underscore": counted.count("_"),
        "num_slash": counted.count("/"),
        "num_at": counted.count("@"),
        "num_question": counted.count("?"),
        "num_equal": counted.count("="),
        "num_ampersand": counted.count("&"),
        "num_percent": counted.count("%"),
        "num_digits": digits,
        "digit_ratio": digits / len(counted) if counted else 0.0,
        "num_subdomains": max(dot_count - 1, 0),
        "has_https": int(parsed.scheme == "https"),
        "has_ip": int(bool(IP_RE.match(host))),
        "has_port": int(":" in parsed.netloc),
        "is_shortened": int(any(host == s or host.endswith("." + s) for s in SHORTENERS)),
        "suspicious_word_count": sum(1 for w in SUSPICIOUS_WORDS if w in counted.lower()),
        "url_entropy": _entropy(counted),
        "hostname_entropy": _entropy(host),
        "has_www": int(host.startswith("www.")),
        "tld_length": len(host.rsplit(".", 1)[-1]) if "." in host else 0,
    }


def explain_features(feats: dict) -> list:
    """Turns a raw feature dict into plain-language flags for the scanner
    result page. Separate from whatever the model actually weighs - this
    is just for showing the user *why* something looks off."""
    notes = []

    if feats["has_ip"]:
        notes.append("Uses a raw IP address instead of a domain name")
    if feats["is_shortened"]:
        notes.append("Uses a link-shortening service, which hides the real destination")
    if feats["suspicious_word_count"] > 0:
        n = feats["suspicious_word_count"]
        notes.append(f"Contains {n} word{'s' if n > 1 else ''} commonly seen in phishing links (verify, login, secure, etc.)")
    if not feats["has_https"]:
        notes.append("Not served over HTTPS")
    if feats["num_subdomains"] >= 3:
        notes.append("Unusually deep subdomain chain")
    if feats["url_length"] >= 100:
        notes.append("Very long URL")
    if feats["num_hyphens"] >= 4:
        notes.append("Lots of hyphens in the URL (often used to fake a brand name)")
    if feats["url_entropy"] >= 4.3:
        notes.append("The URL looks fairly random/auto-generated")
    if feats["has_port"]:
        notes.append("Connects on a non-standard port")

    return notes


if __name__ == "__main__":
    import sys, json
    test = sys.argv[1] if len(sys.argv) > 1 else "http://secure-paypal-verify-account.com/login"
    f = extract_features(test)
    print(json.dumps(f, indent=2))
    print(explain_features(f))
