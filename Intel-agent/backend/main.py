from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import requests
from bs4 import BeautifulSoup
import ssl
import socket
from datetime import datetime, timezone
from urllib.parse import urlparse
from cryptography import x509
from cryptography.hazmat.backends import default_backend
import httpx
import dns.resolver
import re

# DATABASE
from sqlalchemy import create_engine, Column, Integer, String, DateTime
from sqlalchemy.orm import declarative_base, sessionmaker
from datetime import datetime as dt


# ---------------- APP SETUP ----------------
app = FastAPI(title="Intel Agent Backend 🛡️")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------- DATABASE ----------------
engine = create_engine("sqlite:///scans.db", connect_args={"check_same_thread": False})
Base = declarative_base()
SessionLocal = sessionmaker(bind=engine)


class Scan(Base):
    __tablename__ = "scans"
    id = Column(Integer, primary_key=True)
    url = Column(String)
    score = Column(Integer)
    grade = Column(String)
    risk = Column(String)
    timestamp = Column(DateTime, default=dt.utcnow)


Base.metadata.create_all(engine)


class ScanRequest(BaseModel):
    url: str


# ---------------- SECURITY HEADERS ----------------
def analyze_security_headers(headers):
    required = {
        "strict-transport-security": ("HIGH", "HSTS enforces HTTPS"),
        "content-security-policy": ("HIGH", "Prevents XSS"),
        "x-frame-options": ("MEDIUM", "Stops clickjacking"),
        "x-content-type-options": ("MEDIUM", "Prevents MIME sniffing"),
        "referrer-policy": ("LOW", "Prevents referrer leak"),
        "permissions-policy": ("LOW", "Restricts browser features")
    }

    missing = []
    present = []
    lower = {k.lower(): v for k, v in headers.items()}

    for key, (risk, desc) in required.items():
        if key in lower:
            present.append({"header": key, "value": lower[key], "description": desc})
        else:
            missing.append({"header": key, "risk": risk, "description": desc})

    high = sum(1 for m in missing if m["risk"] == "HIGH")
    med = sum(1 for m in missing if m["risk"] == "MEDIUM")

    risk = "HIGH" if high else "MEDIUM" if med >= 2 else "LOW"

    return {
        "present_headers": present,
        "missing_headers": missing,
        "overall_risk": risk
    }


# ---------------- SSL ----------------
def get_ssl_info(host):
    try:
        ctx = ssl._create_unverified_context()
        with socket.create_connection((host, 443), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                cert_bin = s.getpeercert(True)
                cert = x509.load_der_x509_certificate(cert_bin, default_backend())

                try:
                    not_after = cert.not_valid_after_utc
                    not_before = cert.not_valid_before_utc
                except:
                    not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)
                    not_before = cert.not_valid_before.replace(tzinfo=timezone.utc)

                now = datetime.now(timezone.utc)
                days_remaining = (not_after - now).days

                return {
                    "https_supported": True,
                    "issuer": cert.issuer.rfc4514_string(),
                    "subject": cert.subject.rfc4514_string(),
                    "valid_from": str(not_before),
                    "valid_to": str(not_after),
                    "days_remaining": days_remaining,
                    "valid": days_remaining > 0
                }

    except Exception as e:
        return {"https_supported": False, "error": str(e)}


# ---------------- TECH DETECT ----------------
def detect_tech(headers, html):
    tech = set()
    s = headers.get("Server", "").lower()
    p = headers.get("X-Powered-By", "").lower()
    h = html.lower()

    if "nginx" in s: tech.add("Nginx")
    if "apache" in s: tech.add("Apache")
    if "cloudflare" in s: tech.add("Cloudflare")
    if "iis" in s: tech.add("IIS")
    if "php" in p: tech.add("PHP")
    if "express" in p: tech.add("Node.js")

    if "wp-content" in h: tech.add("WordPress")
    if "__next" in h: tech.add("Next.js")
    if "react" in h: tech.add("React")
    if "vue" in h: tech.add("Vue")
    if "jquery" in h: tech.add("jQuery")

    return {"tech_detected": bool(tech), "technologies": list(tech)}


# ---------------- ADVANCED DETECTORS ----------------
def detect_cookies(headers):
    c = headers.get("set-cookie", "").lower()
    return {
        "http_only": "httponly" in c,
        "secure": "secure" in c,
        "samesite": "samesite" in c
    }


def detect_http_version(url):
    try:
        with httpx.Client(http2=True) as c:
            r = c.get(url, timeout=6)
            return r.http_version
    except:
        return "Unknown"


def detect_ip(host):
    try:
        return socket.gethostbyname(host)
    except:
        return "Unknown"


def detect_cdn(host):
    try:
        cname = dns.resolver.resolve(host, "CNAME")[0].target.to_text()
        if "cloudflare" in cname: return "Cloudflare"
        if "akamai" in cname: return "Akamai"
        if "fastly" in cname: return "Fastly"
        if "cdn" in cname: return "Generic CDN"
        return "Unidentified CDN"
    except:
        return "None Detected"


# ---------------- SCORE + EXPLANATION ----------------
def calculate_score(sec, ssl):
    score = 100

    for m in sec["missing_headers"]:
        if m["risk"] == "HIGH": score -= 25
        elif m["risk"] == "MEDIUM": score -= 15
        else: score -= 5

    if not ssl["https_supported"]: score -= 40
    elif not ssl.get("valid", True): score -= 20
    elif ssl.get("days_remaining", 100) < 30: score -= 10

    return max(1, min(score, 100))


def grade(score):
    if score >= 90: return "A+"
    if score >= 80: return "A"
    if score >= 70: return "B"
    if score >= 60: return "C"
    if score >= 40: return "D"
    return "F"


def explain(sec, score):
    text = []
    if score >= 80:
        text.append("Website security is strong.")
    elif score >= 60:
        text.append("Security is moderate and needs improvement.")
    else:
        text.append("Security is weak and requires urgent attention.")

    critical = [m["header"] for m in sec["missing_headers"] if m["risk"] == "HIGH"]
    if critical:
        text.append("Critical protections missing: " + ", ".join(critical))

    text.append(f"Final Score: {score}/100")
    return " ".join(text)


# ---------------- MAIN WEBSITE SCAN ----------------
@app.post("/scan")
def scan(request: ScanRequest):
    url = request.url.strip()
    if not url.startswith("http"):
        url = "https://" + url

    res = requests.get(url, timeout=12)
    soup = BeautifulSoup(res.text, "html.parser")

    security = analyze_security_headers(res.headers)
    host = urlparse(url).hostname
    ssl_info = get_ssl_info(host)
    tech = detect_tech(res.headers, res.text)

    score = calculate_score(security, ssl_info)
    explanation = explain(security, score)

    cookies = detect_cookies(res.headers)
    http_version = detect_http_version(url)
    ip = detect_ip(host)
    cdn = detect_cdn(host)

    db = SessionLocal()
    db.add(Scan(url=url, score=score, grade=grade(score), risk=security["overall_risk"]))
    db.commit()
    db.close()

    return {
        "status": "success",
        "url": url,
        "title": soup.title.string if soup.title else "No Title",
        "status_code": res.status_code,
        "description": soup.find("meta", {"name": "description"}).get("content") if soup.find("meta", {"name": "description"}) else "",
        "content_length": len(res.text),

        "security_analysis": security,
        "ssl_information": ssl_info,
        "tech_stack": tech,

        "security_score": score,
        "security_grade": grade(score),
        "explanation": explanation,

        "advanced_security": {
            "cookies": cookies,
            "http_version": http_version,
            "cdn": cdn,
            "network": {"ip": ip}
        }
    }


# ---------------- LINK SAFETY CHECKER ----------------
@app.post("/check_url")
def check_url(data: dict):
    url = data.get("url", "").strip()

    if not url:
        return {"status": "error", "message": "URL required"}

    if not url.startswith("http"):
        url = "https://" + url

    parsed = urlparse(url)
    domain = parsed.hostname or ""

    risk_reasons = []
    score = 0

    # Suspicious TLDs
    bad_tlds = ["ru", "zip", "xyz", "top", "fit", "uno", "click", "loan"]
    if any(domain.endswith("." + t) for t in bad_tlds):
        score += 30
        risk_reasons.append("Suspicious top-level domain")

    # IP instead of domain
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
        score += 40
        risk_reasons.append("URL uses raw IP instead of domain")

    # too many subdomains
    if domain.count(".") >= 3:
        score += 20
        risk_reasons.append("Too many subdomains (possible phishing)")

    # phishing keywords
    phishing_words = ["verify", "secure", "update", "login", "bank", "unlock", "account"]
    if any(w in url.lower() for w in phishing_words):
        score += 20
        risk_reasons.append("Contains phishing related keywords")

    # SSL / Reachability
    try:
        requests.get(url, timeout=6)
    except:
        score += 25
        risk_reasons.append("URL unreachable or SSL failed")

    # Verdict
    if score >= 70:
        verdict = "HARMFUL"
        risk = "HIGH"
    elif score >= 30:
        verdict = "SUSPICIOUS"
        risk = "MEDIUM"
    else:
        verdict = "SAFE"
        risk = "LOW"

    return {
        "status": "success",
        "url": url,
        "verdict": verdict,
        "risk_level": risk,
        "score": score,
        "reasons": risk_reasons
    }


# ---------------- HISTORY ----------------
@app.get("/history")
def history():
    db = SessionLocal()
    rows = db.query(Scan).order_by(Scan.id.desc()).limit(20).all()
    db.close()
    return [{"url": r.url, "score": r.score, "grade": r.grade, "risk": r.risk, "timestamp": r.timestamp} for r in rows]


@app.get("/")
def home():
    return {"message": "Intel Agent Backend Running 🛡️"}
