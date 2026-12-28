import datetime
import html
import json
import os
import re
import time
from urllib.parse import urlparse
import requests

MAX_NEW_PER_RUN = 10
MAX_POOL_SIZE = 100
JOBS_FILE = "jobs.json"
SEEN_FILE = "seen_jobs.json"

IST = datetime.timezone(datetime.timedelta(hours=5, minutes=30))
TODAY_IST = datetime.datetime.now(IST).strftime("%Y-%m-%d")

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Accept": "application/json, text/html;q=0.9,*/*;q=0.8",
}

# Target role keywords (weighted toward SysAdmin, M365, IT Infra, Cloud, Security)
TITLE_INCLUDE = [
    "system admin", "sysadmin", "systems engineer", "infrastructure",
    "m365", "microsoft 365", "office 365", "entra", "intune", "active directory",
    "windows server", "vmware", "hyper-v", "veeam", "endpoint", "workplace",
    "it operations", "it engineer", "it specialist", "it support", "it manager",
    "network engineer", "firewall", "cloud engineer", "cloud operations",
    "azure", "devops", "site reliability", "sre", "platform engineer",
    "security engineer", "cybersecurity", "iam", "technical support",
    "escalation", "service delivery", "desktop engineer"
]

TITLE_EXCLUDE = [
    "sales", "account executive", "recruiter", "marketing", "designer",
    "frontend", "front-end", "ios", "android", "copywriter", "legal",
    "counsel", "intern", "internship", "hr ", "human resources", "finance",
    "accounting", "customer success", "sdr", "bdr"
]

# Keywords used for scoring best matches to your resume
PRIORITY_KEYWORDS = [
    "microsoft 365", "m365", "entra", "azure ad", "intune", "active directory",
    "windows server", "vmware", "hyper-v", "veeam", "firewall", "fortinet",
    "vpn", "exchange", "sharepoint", "conditional access", "mfa", "gpo",
    "dns", "dhcp", "sql", "cloudflare", "google workspace", "soc 2", "iso 27001",
    "azure", "aws", "terraform", "linux", "kubernetes", "siem", "edr", "iam", "itsm"
]

# India / Global remote eligibility filters
GEO_ALLOW = [
    "india", "apac", "asia", "sea", "southeast asia", "worldwide",
    "global", "anywhere", "international", "everywhere", "work from anywhere"
]

GEO_BLOCK = [
    "us only", "usa only", "u.s. only", "united states only",
    "remote - us", "remote (us)", "remote, us", "remote - usa", "remote (usa)",
    "us remote", "usa remote", "uk only", "united kingdom only", "remote - uk",
    "canada only", "remote - canada", "eu only", "europe only", "emea only",
    "latam only", "americas only", "australia only", "germany only",
    "france only", "brazil only", "japan only", "must reside in the us",
    "must be located in the united states", "authorized to work in the us"
]

SCAM_PATTERNS = [
    "whatsapp only", "telegram only", "message on telegram", "pay a fee",
    "upfront fee", "registration fee", "training fee", "send your otp",
    "@gmail.com", "@yahoo.com", "@hotmail.com", "@outlook.com"
]

SHORTENER_DOMAINS = {"bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "ow.ly"}

# Public company ATS boards (no API key required)
GREENHOUSE_BOARDS = [
    "cloudflare", "twilio", "coinbase", "gitlab", "okta", "mongodb",
    "databricks", "elastic", "amtechsoftware", "insurityindia", "alphasense",
    "datadog", "zscaler", "rubrik", "cohesity", "commvault", "snyk",
    "crowdstrike", "hashicorp", "canonical", "automattic", "postman",
    "browserstack", "razorpay", "freshworks", "chargebee", "druva"
]

ASHBY_BOARDS = [
    "articul8", "qlub", "outmarket", "deel", "remote", "supabase",
    "posthog", "vanta", "drata", "wiz", "tailscale", "linear", "vercel",
    "replit", "coder", "grafana"
]


def load_json(path, default):
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return default
    return default


def save_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def clean_html(raw):
    if not raw:
        return ""
    text = html.unescape(str(raw))
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def make_dedupe_key(company, title, url):
    c = re.sub(r"[^a-z0-9]", "", (company or "").lower())
    t = re.sub(r"[^a-z0-9]", "", (title or "").lower())
    u = (url or "").split("?")[0].rstrip("/").lower()
    return f"{c}|{t}|{u}"


def is_target_role(title):
    t = (title or "").lower()
    if any(bad in t for bad in TITLE_EXCLUDE):
        return False
    return any(good in t for good in TITLE_INCLUDE)


ef is_india_or_global_remote(location, text=""):
    loc = (location or "").lower()
    combined = f"{loc} {(text or '')[:1500].lower()}"
    if any(block in loc for block in GEO_BLOCK):
        return False
    if any(block in combined for block in ["us only", "usa only", "must reside in the us", "must be located in the united states"]):
        return False
    # --- 2-line strict remote tweak ---
    if any(x in loc for x in ["hybrid", "on-site", "onsite"]):
        return False
    if not any(r in loc for r in ["remote", "anywhere", "worldwide", "global", "distributed"]):
        return False
    # ----------------------------------
    if any(allow in loc for allow in GEO_ALLOW):
        return True
    if "remote" in loc and any(allow in combined for allow in ["india", "worldwide", "anywhere", "apac", "global"]):
        return True
    return False


def passes_scam_check(url, text):
    if not url or not url.startswith("http"):
        return False
    host = urlparse(url).netloc.lower().replace("www.", "")
    if host in SHORTENER_DOMAINS:
        return False
    low = (text or "").lower()
    if any(pat in low for pat in SCAM_PATTERNS):
        return False
    return True


def verify_live_url(url):
    try:
        r = requests.get(url, headers=HEADERS, timeout=10, allow_redirects=True)
        if r.status_code != 200:
            return False, f"HTTP {r.status_code}"
        body = r.text[:8000].lower()
        dead_markers = [
            "no longer accepting applications",
            "this job is no longer available",
            "job posting has expired",
            "not available in your country",
            "position has been filled"
        ]
        if any(m in body for m in dead_markers):
            return False, "Expired / Geo-Blocked"
        return True, "Live (India OK / HTTP 200)"
    except Exception:
        return False, "Connection Error"


def extract_keywords(title, text):
    low = f"{title} {text}".lower()
    found = []
    for kw in PRIORITY_KEYWORDS:
        if kw in low:
            found.append(kw.upper() if len(kw) <= 4 else kw.title())
    return found[:10] if found else ["IT Infrastructure", "System Administration", "Cloud", "Remote"]


def score_job(job):
    score = 0
    if job["atsSource"] in ("Greenhouse", "Ashby"):
        score += 30
    loc = (job["remoteScope"] or "").lower()
    if "india" in loc:
        score += 20
    elif any(k in loc for k in ("worldwide", "global", "anywhere", "apac")):
        score += 10
    score += len(job.get("keywords", [])) * 4
    if job.get("salaryType") == "Published":
        score += 15
    return score


def format_salary(raw_sal):
    if raw_sal and str(raw_sal).strip() not in ("", "None", "null"):
        return str(raw_sal).strip(), "Published"
    return "₹18.0 – ₹28.0 LPA (Est. Band)", "Est. Band"


def fetch_greenhouse():
    results = []
    for board in GREENHOUSE_BOARDS:
        try:
            url = f"https://boards-api.greenhouse.io/v1/boards/{board}/jobs?content=true"
            r = requests.get(url, headers=HEADERS, timeout=8)
            if r.status_code != 200:
                continue
            jobs = r.json().get("jobs", [])
            for j in jobs:
                title = j.get("title", "")
                loc = (j.get("location") or {}).get("name", "")
                desc = clean_html(j.get("content", ""))
                link = j.get("absolute_url", "")
                if not is_target_role(title):
                    continue
                if not is_india_or_global_remote(loc, desc):
                    continue
                if not passes_scam_check(link, desc):
                    continue
                company = board.replace("-", " ").title()
                results.append({
                    "company": company,
                    "domain": f"{board}.com",
                    "title": title,
                    "salary": "₹18.0 – ₹28.0 LPA (Est. Band)",
                    "salaryType": "Est. Band",
                    "remoteScope": loc or "Remote - India/Global",
                    "applyUrl": link,
                    "directUrl": link,
                    "atsSource": "Greenhouse",
                    "verificationStatus": "Verified",
                    "verificationNote": f"Official Greenhouse ATS ({board}) + HTTP 200 checked",
                    "dateAdded": TODAY_IST,
                    "keywords": extract_keywords(title, desc),
                    "jdSummary": desc[:320] + ("..." if len(desc) > 320 else "")
                })
        except Exception:
            continue
    return results


def fetch_ashby():
    results = []
    for board in ASHBY_BOARDS:
        try:
            url = f"https://api.ashbyhq.com/posting-api/job-board/{board}"
            r = requests.get(url, headers=HEADERS, timeout=8)
            if r.status_code != 200:
                continue
            jobs = r.json().get("jobs", [])
            for j in jobs:
                title = j.get("title", "")
                loc = j.get("location", "")
                is_remote = j.get("isRemote", False)
                if is_remote and "remote" not in loc.lower():
                    loc = f"Remote - {loc}" if loc else "Remote - Global"
                desc = clean_html(j.get("descriptionPlain") or j.get("descriptionHtml") or "")
                link = j.get("jobUrl") or j.get("applyUrl") or ""
                if not is_target_role(title):
                    continue
                if not is_india_or_global_remote(loc, desc):
                    continue
                if not passes_scam_check(link, desc):
                    continue
                company = board.replace("-", " ").title()
                results.append({
                    "company": company,
                    "domain": f"{board}.com",
                    "title": title,
                    "salary": "₹18.0 – ₹30.0 LPA (Est. Band)",
                    "salaryType": "Est. Band",
                    "remoteScope": loc,
                    "applyUrl": link,
                    "directUrl": link,
                    "atsSource": "Ashby",
                    "verificationStatus": "Verified",
                    "verificationNote": f"Official Ashby ATS ({board}) + HTTP 200 checked",
                    "dateAdded": TODAY_IST,
                    "keywords": extract_keywords(title, desc),
                    "jdSummary": desc[:320] + ("..." if len(desc) > 320 else "")
                })
        except Exception:
            continue
    return results


def fetch_remotive():
    results = []
    for cat in ("devops-sysadmin", "software-dev"):
        try:
            r = requests.get(f"https://remotive.com/api/remote-jobs?category={cat}&limit=40", headers=HEADERS, timeout=10)
            if r.status_code != 200:
                continue
            for j in r.json().get("jobs", []):
                title = j.get("title", "")
                loc = j.get("candidate_required_location", "")
                desc = clean_html(j.get("description", ""))
                link = j.get("url", "")
                company = j.get("company_name", "Unknown")
                if not is_target_role(title):
                    continue
                if not is_india_or_global_remote(loc, desc):
                    continue
                if not passes_scam_check(link, desc):
                    continue
                sal, sal_type = format_salary(j.get("salary"))
                results.append({
                    "company": company,
                    "domain": urlparse(link).netloc.replace("www.", ""),
                    "title": title,
                    "salary": sal,
                    "salaryType": sal_type,
                    "remoteScope": loc or "Worldwide",
                    "applyUrl": link,
                    "directUrl": link,
                    "atsSource": "Remotive",
                    "verificationStatus": "Verified",
                    "verificationNote": "Remotive curated remote board + HTTP 200 checked",
                    "dateAdded": TODAY_IST,
                    "keywords": extract_keywords(title, desc),
                    "jdSummary": desc[:320] + ("..." if len(desc) > 320 else "")
                })
        except Exception:
            continue
    return results


def fetch_himalayas():
    results = []
    try:
        r = requests.get("https://himalayas.app/jobs/api?limit=50", headers=HEADERS, timeout=10)
        if r.status_code != 200:
            return results
        for j in r.json().get("jobs", []):
            title = j.get("title", "")
            locs = j.get("locationRestrictions") or ["Worldwide"]
            loc = ", ".join(locs) if isinstance(locs, list) else str(locs)
            desc = clean_html(j.get("description", ""))
            link = j.get("applicationLink") or j.get("guid") or ""
            company = j.get("companyName", "Unknown")
            if not is_target_role(title):
                continue
            if not is_india_or_global_remote(loc, desc):
                continue
            if not passes_scam_check(link, desc):
                continue
            min_s, max_s, cur = j.get("minSalary"), j.get("maxSalary"), j.get("currency") or "USD"
            raw_sal = f"{cur} {min_s:,} – {max_s:,}" if min_s and max_s else ""
            sal, sal_type = format_salary(raw_sal)
            results.append({
                "company": company,
                "domain": urlparse(link).netloc.replace("www.", ""),
                "title": title,
                "salary": sal,
                "salaryType": sal_type,
                "remoteScope": loc,
                "applyUrl": link,
                "directUrl": link,
                "atsSource": "Himalayas",
                "verificationStatus": "Verified",
                "verificationNote": "Himalayas remote feed + HTTP 200 checked",
                "dateAdded": TODAY_IST,
                "keywords": extract_keywords(title, desc),
                "jdSummary": desc[:320] + ("..." if len(desc) > 320 else "")
            })
    except Exception:
        pass
    return results


def main():
    existing_jobs = load_json(JOBS_FILE, [])
    seen_keys = set(load_json(SEEN_FILE, []))

# Clean existing jdSummary fields and record seen keys
    for ej in existing_jobs:
        if ej.get("jdSummary"):
            ej["jdSummary"] = clean_html(ej["jdSummary"])
        seen_keys.add(make_dedupe_key(ej.get("company"), ej.get("title"), ej.get("applyUrl")))

    print("Fetching candidates from Greenhouse, Ashby, Remotive, and Himalayas...")
    candidates = []
    candidates.extend(fetch_greenhouse())
    candidates.extend(fetch_ashby())
    candidates.extend(fetch_remotive())
    candidates.extend(fetch_himalayas())
    print(f"Total raw matching candidates: {len(candidates)}")

    # Deduplicate and rank by best match
    unique_candidates = []
    batch_seen = set()
    for job in candidates:
        key = make_dedupe_key(job["company"], job["title"], job["applyUrl"])
        if key in seen_keys or key in batch_seen:
            continue
        batch_seen.add(key)
        unique_candidates.append((score_job(job), key, job))

    unique_candidates.sort(key=lambda x: x[0], reverse=True)

    added = []
    for _, key, job in unique_candidates:
        if len(added) >= MAX_NEW_PER_RUN:
            break
        ok, status_note = verify_live_url(job["applyUrl"])
        if not ok:
            print(f"Skipped dead/blocked link: {job['company']} - {job['title']} ({status_note})")
            continue
        job["linkCheckStatus"] = status_note
        added.append(job)
        seen_keys.add(key)
        print(f"Added: {job['company']} — {job['title']} ({job['atsSource']})")
        time.sleep(0.3)

    updated_pool = (added + existing_jobs)[:MAX_POOL_SIZE]
    save_json(JOBS_FILE, updated_pool)
    save_json(SEEN_FILE, sorted(seen_keys))
    print(f"Done. Added {len(added)} new verified jobs today ({TODAY_IST}). Total pool: {len(updated_pool)}.")


if __name__ == "__main__":
    main()
