import datetime
import html
import json
import os
import re
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse
import requests

MAX_NEW_PER_RUN = 15
MAX_PER_COMPANY_PER_RUN = 2
MAX_POOL_SIZE = 200
MAX_SALARY_LOOKUPS_PER_RUN = 6  # Protects JSearch 200 req/month free quota
MIN_SALARY_INR = 1200000        # ₹12 LPA minimum
MIN_SALARY_USD = 14000          # ~₹12 LPA equivalent
JOBS_FILE = "jobs.json"
SEEN_FILE = "seen_jobs.json"

IST = datetime.timezone(datetime.timedelta(hours=5, minutes=30))
TODAY_IST = datetime.datetime.now(IST).strftime("%Y-%m-%d")

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Accept": "application/json, application/xml, text/xml, text/html;q=0.9,*/*;q=0.8",
}

TRUSTED_OR_BOT_WALLED_DOMAINS = (
    "indeed.co.in", "in.indeed.com", "indeed.com", "naukri.com", "linkedin.com",
    "remoteok.com", "weworkremotely.com", "workingnomads.com", "himalayas.app", "jobicy.com"
)

TITLE_INCLUDE = [
    "system admin", "sysadmin", "systems engineer", "system engineer", "infrastructure",
    "infrastructure support", "m365", "microsoft 365", "office 365", "entra", "intune",
    "active directory", "windows server", "vmware", "hyper-v", "veeam", "endpoint",
    "workplace", "it operations", "it engineer", "it specialist", "it administrator",
    "it analyst", "it systems", "corporate it", "enterprise it", "google workspace",
    "desktop engineer", "desktop support", "mdm", "mac admin",
    "tier 2", "tier 3", "tier ii", "tier iii", "l2 ", "l3 ", "level 2", "level 3",
    "help desk", "helpdesk", "service desk", "it support", "technical support",
    "support engineer", "support specialist", "escalation", "service delivery",
    "application support", "cloud support", "production support",
    "network engineer", "network admin", "network support", "firewall", "cloud engineer",
    "cloud operations", "cloud admin", "azure", "security engineer", "cybersecurity",
    "security analyst", "security operations", "soc analyst", "soc engineer", "soc lead",
    "soc manager", "soc specialist", "incident response", "threat analyst", "siem",
    "iam", "identity",
    "it manager", "it lead", "it team lead", "support lead", "support team lead",
    "support manager", "helpdesk lead", "help desk lead", "helpdesk manager",
    "service desk lead", "service desk manager", "infrastructure lead",
    "operations lead", "operations team lead", "technical lead", "tech team lead",
    "team lead"
]

TITLE_EXCLUDE = [
    "software engineer", "software developer", "developer", "programmer", "swe",
    "backend", "back-end", "frontend", "front-end", "full stack", "fullstack", "full-stack",
    "ios", "android", "mobile", "data engineer", "data scientist", "machine learning",
    "ml engineer", "ai engineer", "qa engineer", "test engineer", "sdet", "automation qa",
    "firmware", "embedded", "blockchain", "web developer", "kernel", "devops developer",
    "linux admin", "linux engineer", "linux systems", "unix admin", "rhel",
    "tier 1", "tier i ", "l1 ", "level 1", "intern", "internship", "fresher",
    "entry level", "entry-level", "apprentice", "trainee",
    "product manager", "product lead", "product owner", "program manager",
    "sales", "account executive", "recruiter", "marketing", "designer", "copywriter",
    "legal", "counsel", "hr ", "human resources", "finance", "accounting",
    "customer success", "sdr", "bdr", "content", "social media", "graphic",
    "video editor", "bookkeeper", "payroll", "supply chain", "logistics"
]

IT_LEAD_CONTEXT = [
    "it ", "infrastructure", "support", "helpdesk", "help desk", "service desk",
    "soc", "security", "cloud", "system", "network", "operations", "endpoint",
    "m365", "microsoft 365", "windows", "azure", "tier 2", "tier 3", "escalation"
]

PRIORITY_KEYWORDS = [
    "microsoft 365", "m365", "entra", "azure ad", "intune", "active directory",
    "windows server", "vmware", "hyper-v", "veeam", "firewall", "fortinet",
    "sophos", "vpn", "exchange", "sharepoint", "conditional access", "mfa", "gpo",
    "dns", "dhcp", "cloudflare", "google workspace", "addigy", "jamf", "keeper",
    "soc", "siem", "edr", "sentinel", "splunk", "incident response", "soc 2",
    "iso 27001", "azure", "aws", "iam", "itsm", "okta", "servicenow", "zendesk",
    "tier 2", "tier 3", "helpdesk", "endpoint", "mdm", "sso", "saml", "bash", "json"
]

WINDOWS_IT_SOC_SIGNALS = [
    "windows", "microsoft 365", "m365", "office 365", "o365", "active directory",
    "entra", "azure ad", "intune", "google workspace", "macos", "jamf", "addigy",
    "okta", "firewall", "fortinet", "sophos", "palo alto", "vmware", "hyper-v",
    "veeam", "exchange", "sharepoint", "endpoint", "mdm", "helpdesk", "help desk",
    "service desk", "tier 2", "tier 3", "itsm", "servicenow", "jira service",
    "cloudflare", "keeper", "1password", "workplace", "iam", "sso", "saml",
    "azure", "aws", "siem", "edr", "soc", "splunk", "sentinel", "crowdstrike",
    "incident response", "soc 2", "iso 27001", "technical support",
    "troubleshooting", "ticketing", "zendesk", "network", "team lead"
]

LINUX_ONLY_SIGNALS = [
    "linux", "ubuntu", "rhel", "red hat", "redhat", "centos", "debian", "unix", "kernel"
]

CODING_HEAVY_SIGNALS = [
    "software development", "software engineering", "writing production code",
    "production code", "data structures and algorithms", "algorithms and data structures",
    "coding interview", "leetcode", "coding experience required", "strong coding skills",
    "full-stack", "full stack", "backend development", "frontend development",
    "microservices", "golang", "ruby on rails", "c++", "c#", "rust ",
    "react", "angular", "vue.js", "node.js", "typescript", "java ",
    "spring boot", "django", "flask", "kotlin", "swift", "php ", "laravel",
    "object-oriented programming", "build web applications", "develop software"
]

FOREIGN_LOCATIONS = [
    "united states", "usa", "u.s.", "us only", "americas", "north america", "latam",
    "latin america", "canada", "mexico", "brazil", "colombia", "argentina", "chile",
    "peru", "costa rica", "uk", "united kingdom", "london", "ireland", "dublin",
    "europe", "emea", "eu only", "germany", "berlin", "munich", "france", "paris",
    "spain", "madrid", "barcelona", "italy", "netherlands", "amsterdam", "poland",
    "portugal", "sweden", "switzerland", "belgium", "austria", "czech", "romania",
    "ukraine", "israel", "tel aviv", "japan", "tokyo", "korea", "seoul", "china",
    "taiwan", "hong kong", "singapore", "australia", "sydney", "melbourne",
    "new zealand", "philippines", "vietnam", "malaysia", "indonesia", "thailand",
    "south africa", "nigeria", "egypt", "uae", "dubai", "saudi",
    "foster city", "san francisco", "new york", "seattle", "austin", "boston",
    "chicago", "los angeles", "denver", "atlanta", "miami", "toronto", "vancouver"
]

US_STATE_RE = re.compile(
    r",\s*(al|ak|az|ar|ca|co|ct|de|fl|ga|hi|id|il|ia|ks|ky|la|me|md|ma|mi|mn|ms|mo|mt|ne|nv|nh|nj|nm|ny|nc|nd|oh|ok|or|pa|ri|sc|sd|tn|tx|ut|vt|va|wa|wv|wi|wy)\b"
)

SCAM_PATTERNS = [
    "whatsapp only", "telegram only", "message on telegram", "pay a fee",
    "upfront fee", "registration fee", "training fee", "send your otp",
    "@gmail.com", "@yahoo.com", "@hotmail.com", "@outlook.com"
]

SHORTENER_DOMAINS = {"bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "ow.ly"}

GREENHOUSE_BOARDS = [
    "cloudflare", "twilio", "coinbase", "gitlab", "okta", "mongodb",
    "databricks", "elastic", "amtechsoftware", "insurityindia", "alphasense",
    "datadog", "zscaler", "rubrik", "cohesity", "commvault", "snyk",
    "crowdstrike", "hashicorp", "canonical", "automattic", "postman",
    "browserstack", "razorpay", "freshworks", "chargebee", "druva",
    "onetrust", "fictiv", "jumio", "stripe", "hubspot", "pagerduty",
    "fastly", "sentinelone", "rapid7", "qualys", "sailpoint", "cyberark",
    "veeam", "nutanix", "purestorage", "confluent", "snowflake", "airtable",
    "notion", "figma", "zapier", "webflow", "retool", "cockroachlabs",
    "launchdarkly", "amplitude", "mixpanel", "braze", "intercom", "zendesk",
    "acquia", "contentful", "algolia", "auth0", "newrelic", "sumologic",
    "dynatrace", "tenable", "veracode", "checkr", "gusto", "flexport",
    "brex", "plaid", "adyen", "wise", "revolut", "knowbe4", "beyondtrust",
    "expel", "redcanary", "reliaquest", "connectwise", "n-able"
]

ASHBY_BOARDS = [
    "articul8", "qlub", "outmarket", "deel", "remote", "supabase",
    "posthog", "vanta", "drata", "wiz", "tailscale", "linear", "vercel",
    "replit", "coder", "grafana", "oyster", "rippling", "airbyte",
    "dbtlabs", "ramp", "mercury", "ashby", "neon", "railway", "render",
    "elevenlabs", "perplexity", "chainguard", "teleport", "temporal",
    "incident", "cribl", "chronicle"
]

LEVER_BOARDS = [
    "1password", "bitwarden", "malwarebytes", "arcticwolf", "huntress",
    "ninjaone", "kaseya", "pax8", "acronis", "proton", "duckduckgo",
    "kinsta", "helpscout", "doist", "buffer", "toggl", "atlassian",
    "sophos", "mimecast", "proofpoint", "threatlocker", "addigy",
    "jumpcloud", "kandji"
]

SMARTRECRUITERS_BOARDS = [
    "Eurofins", "Nagarro", "ServiceNow", "Equinix", "SoftServe",
    "Ensono", "Rackspace", "Visa", "Bosch", "Collibra",
    "EPAMSystems", "Globant", "PublicisSapient", "Amdocs", "Wipro"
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


def make_role_key(company, title):
    c = re.sub(r"[^a-z0-9]", "", (company or "").lower())
    t = re.sub(r"[^a-z0-9]", "", (title or "").lower())
    return f"{c}|{t}"


def make_dedupe_key(company, title, url):
    u = (url or "").split("?")[0].rstrip("/").lower()
    return f"{make_role_key(company, title)}|{u}"


def is_target_role(title, desc=""):
    t = (title or "").lower()
    if any(bad in t for bad in TITLE_EXCLUDE):
        return False
    if not any(good in t for good in TITLE_INCLUDE):
        return False
    if ("team lead" in t or "technical lead" in t) and not any(ctx in t for ctx in IT_LEAD_CONTEXT):
        if not any(ctx in (desc or "")[:1200].lower() for ctx in IT_LEAD_CONTEXT):
            return False
    return True


def passes_tech_stack_filter(title, desc):
    low = f"{title} {desc}".lower()

    coding_hits = sum(1 for kw in CODING_HEAVY_SIGNALS if kw in low)
    if coding_hits >= 2:
        return False
    if any(hard in low for hard in [
        "writing production code", "coding interview", "leetcode",
        "data structures and algorithms", "software development lifecycle"
    ]):
        return False

    linux_hits = sum(1 for kw in LINUX_ONLY_SIGNALS if kw in low)
    it_hits = sum(1 for kw in WINDOWS_IT_SOC_SIGNALS if kw in low)
    if linux_hits >= 1 and it_hits == 0:
        return False

    return True


def passes_salary_floor(min_sal=None, max_sal=None, currency="INR"):
    try:
        vals = [float(v) for v in (min_sal, max_sal) if v is not None and str(v).strip() != ""]
        if not vals:
            return True
        top_val = max(vals)
        cur = (currency or "INR").upper()
        if cur == "INR":
            if top_val < 200:
                return top_val >= 12
            return top_val >= MIN_SALARY_INR
        if cur in ("USD", "EUR", "GBP", "CAD", "AUD"):
            if top_val < 200:
                return top_val >= 7
            return top_val >= MIN_SALARY_USD
    except Exception:
        return True
    return True


def format_numeric_salary(min_s, max_s, currency="INR", period="YEAR"):
    """Formats numeric salary ranges cleanly (LPA for INR, annual for USD/EUR/GBP)."""
    try:
        cur = (currency or "INR").upper()
        per = (period or "YEAR").upper()
        mult = 12 if "MONTH" in per else (2080 if "HOUR" in per else 1)

        lo = float(min_s) * mult if min_s else None
        hi = float(max_s) * mult if max_s else None
        if not lo and not hi:
            return ""
        if cur == "INR":
            if lo and hi:
                return f"₹{lo / 100000:.1f} – ₹{hi / 100000:.1f} LPA"
            val = lo or hi
            return f"~₹{val / 100000:.1f} LPA"
        if lo and hi:
            return f"{cur} {int(lo):,} – {int(hi):,}/yr"
        val = lo or hi
        return f"~{cur} {int(val):,}/yr"
    except Exception:
        return ""


def extract_salary_from_text(text):
    """Extracts explicitly published salary ranges from job descriptions if API field is blank."""
    if not text:
        return ""
    sample = text[:5000]

    # INR LPA patterns: e.g. "15 - 22 LPA", "₹14.5 – ₹20 LPA", "INR 18 LPA"
    m = re.search(
        r"(?:₹|rs\.?|inr)?\s*(\d{1,2}(?:\.\d{1,2})?)\s*(?:[-–—to]+)\s*(?:₹|rs\.?|inr)?\s*(\d{1,2}(?:\.\d{1,2})?)\s*(?:lpa|lakhs?|lacs?)\b",
        sample,
        re.IGNORECASE,
    )
    if m:
        lo, hi = float(m.group(1)), float(m.group(2))
        if 3 <= lo <= hi <= 150:
            return f"₹{lo:.1f} – ₹{hi:.1f} LPA"

    # USD/EUR/GBP full annual ranges: e.g. "$70,000 - $95,000", "USD 60,000 – 85,000"
    m = re.search(
        r"(USD|EUR|GBP|\$|€|£)\s*(\d{2,3},\d{3})\s*(?:[-–—to]+)\s*(?:USD|EUR|GBP|\$|€|£)?\s*(\d{2,3},\d{3})",
        sample,
        re.IGNORECASE,
    )
    if m:
        sym = m.group(1).upper()
        cur = {"$": "USD", "€": "EUR", "£": "GBP"}.get(sym, sym)
        return f"{cur} {m.group(2)} – {m.group(3)}/yr"

    # Short k ranges: e.g. "$80k - $110k"
    m = re.search(
        r"(USD|EUR|GBP|\$|€|£)\s*(\d{2,3})\s*k\s*(?:[-–—to]+)\s*(?:USD|EUR|GBP|\$|€|£)?\s*(\d{2,3})\s*k\b",
        sample,
        re.IGNORECASE,
    )
    if m:
        sym = m.group(1).upper()
        cur = {"$": "USD", "€": "EUR", "£": "GBP"}.get(sym, sym)
        return f"{cur} {int(m.group(2)) * 1000:,} – {int(m.group(3)) * 1000:,}/yr"

    return ""


def format_salary(raw_sal, desc=""):
    """Returns published salary from API or JD text; otherwise strictly Unlisted."""
    if raw_sal and str(raw_sal).strip() not in ("", "None", "null", "0"):
        return str(raw_sal).strip(), "Published"
    from_desc = extract_salary_from_text(desc)
    if from_desc:
        return from_desc, "Published"
    return "Unlisted", "Unlisted"


def lookup_company_salary_estimate(company, title, remote_scope, cache):
    """Queries JSearch /company-job-salary for employee-reported estimates (Glassdoor/Indeed/etc.)."""
    api_key = os.environ.get("RAPIDAPI_KEY", "").strip()
    if not api_key or not company or company.lower() in ("unknown", "weworkremotely employer"):
        return None, None

    cache_key = make_role_key(company, title)
    if cache_key in cache:
        return cache[cache_key]

    clean_title = re.sub(r"\(.*?\)", "", title).split("-")[0].split("|")[0].strip()
    loc = "India" if "india" in (remote_scope or "").lower() else "India"

    try:
        r = requests.get(
            "https://jsearch.p.rapidapi.com/company-job-salary",
            headers={
                "X-RapidAPI-Key": api_key,
                "X-RapidAPI-Host": "jsearch.p.rapidapi.com",
            },
            params={
                "company": company,
                "job_title": clean_title,
                "location": loc,
                "location_type": "COUNTRY",
            },
            timeout=12,
        )
        if r.status_code != 200:
            cache[cache_key] = (None, None)
            return None, None

        entries = r.json().get("data") or []
        for entry in entries:
            min_s = entry.get("min_salary") or entry.get("min_base_salary")
            max_s = entry.get("max_salary") or entry.get("max_base_salary")
            med_s = entry.get("median_salary") or entry.get("median_base_salary")
            cur = entry.get("salary_currency") or "INR"
            period = entry.get("salary_period") or "YEAR"
            publisher = (entry.get("publisher_name") or "Employee Data").strip()

            if min_s or max_s or med_s:
                formatted = format_numeric_salary(min_s or med_s, max_s or med_s, cur, period)
                if formatted:
                    res = (f"{formatted} (Est.)", f"Est. ({publisher})")
                    cache[cache_key] = res
                    return res
    except Exception:
        pass

    cache[cache_key] = (None, None)
    return None, None


def is_india_or_global_remote(location, text="", default_global=False):
    loc = (location or "").strip().lower()
    combined = f"{loc} {(text or '')[:1800].lower()}"

    if any(x in loc for x in ["hybrid", "on-site", "onsite", "in-office", "in office"]):
        return False

    if any(block in combined for block in [
        "us only", "usa only", "u.s. only", "united states only",
        "must reside in the us", "must be located in the united states",
        "authorized to work in the us", "authorized to work in the united states",
        "must be based in the us", "uk only", "canada only", "eu only",
        "emea only", "latam only", "must reside in the uk", "us citizens only",
        "security clearance required", "active secret clearance"
    ]):
        return False

    if any(allow in loc for allow in [
        "india", "apac", "asia", "southeast asia", "worldwide",
        "global", "anywhere", "everywhere", "international"
    ]):
        if default_global or any(r in loc for r in ["remote", "anywhere", "worldwide", "global", "distributed"]):
            return True

    if any(f in loc for f in FOREIGN_LOCATIONS):
        return False
    if US_STATE_RE.search(loc):
        return False

    if default_global and loc in ("", "remote", "100% remote", "fully remote", "remote work", "distributed"):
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
    host = urlparse(url).netloc.lower().replace("www.", "")
    if any(d in host for d in TRUSTED_OR_BOT_WALLED_DOMAINS):
        return True, "Live via Official Feed (India OK)"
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
    return found[:10] if found else ["IT Infrastructure", "System Administration", "Remote"]


def score_job(job):
    score = 0
    src = job["atsSource"]
    if src in ("Greenhouse", "Ashby", "Lever", "SmartRecruiters"):
        score += 28
    elif "JSearch" in src:
        score += 24
    else:
        score += 18
    loc = (job["remoteScope"] or "").lower()
    if "india" in loc:
        score += 35
    elif any(k in loc for k in ("worldwide", "global", "anywhere", "apac")):
        score += 14
    score += len(job.get("keywords", [])) * 4
    if job.get("salaryType") == "Published":
        score += 18
    return score


# --- COMPANY-AGNOSTIC DYNAMIC FEEDS ---

def fetch_himalayas_search():
    results = []
    queries = [
        "system administrator", "help desk", "soc analyst",
        "infrastructure support", "microsoft 365", "it team lead",
        "technical support engineer", "security operations"
    ]
    for q in queries:
        try:
            r = requests.get(
                "https://himalayas.app/jobs/api/search",
                headers=HEADERS,
                params={"q": q, "limit": 20},
                timeout=10
            )
            if r.status_code != 200:
                continue
            for j in r.json().get("jobs", []):
                title = j.get("title", "")
                locs = j.get("locationRestrictions") or []
                loc = ", ".join(locs) if isinstance(locs, list) and locs else "Remote - Worldwide"
                desc = clean_html(j.get("description") or j.get("excerpt") or "")
                link = j.get("applicationLink") or j.get("guid") or ""
                company = j.get("companyName", "Unknown")
                min_s, max_s, cur = j.get("minSalary"), j.get("maxSalary"), j.get("currency") or "USD"
                if not passes_salary_floor(min_s, max_s, cur):
                    continue
                if not is_target_role(title, desc):
                    continue
                if not is_india_or_global_remote(loc, desc, default_global=True):
                    continue
                if not passes_tech_stack_filter(title, desc):
                    continue
                if not passes_scam_check(link, desc):
                    continue
                raw_sal = format_numeric_salary(min_s, max_s, cur, "YEAR") if (min_s or max_s) else ""
                sal, sal_type = format_salary(raw_sal, desc)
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
                    "verificationNote": "Himalayas global remote search API",
                    "dateAdded": TODAY_IST,
                    "keywords": extract_keywords(title, desc),
                    "jdSummary": desc[:320] + ("..." if len(desc) > 320 else "")
                })
        except Exception:
            continue
    return results


def fetch_remoteok():
    results = []
    try:
        r = requests.get("https://remoteok.com/api", headers=HEADERS, timeout=12)
        if r.status_code != 200:
            return results
        data = r.json()
        if not isinstance(data, list):
            return results
        for j in data[1:]:
            if not isinstance(j, dict) or not j.get("position"):
                continue
            title = html.unescape(j.get("position", ""))
            company = html.unescape(j.get("company", "Unknown"))
            loc = (j.get("location") or "").strip() or "Remote - Worldwide"
            desc = clean_html(j.get("description", ""))
            link = j.get("apply_url") or j.get("url") or ""
            min_s = j.get("salary_min") or None
            max_s = j.get("salary_max") or None
            if not passes_salary_floor(min_s, max_s, "USD"):
                continue
            if not is_target_role(title, desc):
                continue
            if not is_india_or_global_remote(loc, desc, default_global=True):
                continue
            if not passes_tech_stack_filter(title, desc):
                continue
            if not passes_scam_check(link, desc):
                continue
            raw_sal = format_numeric_salary(min_s, max_s, "USD", "YEAR") if (min_s or max_s) else ""
            sal, sal_type = format_salary(raw_sal, desc)
            results.append({
                "company": company,
                "domain": urlparse(link).netloc.replace("www.", ""),
                "title": title,
                "salary": sal,
                "salaryType": sal_type,
                "remoteScope": loc,
                "applyUrl": link,
                "directUrl": link,
                "atsSource": "RemoteOK",
                "verificationStatus": "Verified",
                "verificationNote": "RemoteOK public remote feed",
                "dateAdded": TODAY_IST,
                "keywords": extract_keywords(title, desc),
                "jdSummary": desc[:320] + ("..." if len(desc) > 320 else "")
            })
    except Exception:
        pass
    return results


def fetch_weworkremotely():
    results = []
    feeds = [
        "https://weworkremotely.com/categories/remote-devops-sysadmin-jobs.rss",
        "https://weworkremotely.com/categories/remote-customer-support-jobs.rss",
        "https://weworkremotely.com/categories/all-other-remote-jobs.rss",
    ]
    for feed_url in feeds:
        try:
            r = requests.get(feed_url, headers=HEADERS, timeout=12)
            if r.status_code != 200:
                continue
            root = ET.fromstring(r.content)
            for item in root.findall("./channel/item"):
                raw_title = (item.findtext("title") or "").strip()
                link = (item.findtext("link") or "").strip()
                desc = clean_html(item.findtext("description") or "")
                region = (item.findtext("region") or "").strip() or "Remote - Worldwide"
                if ":" in raw_title:
                    company, title = [p.strip() for p in raw_title.split(":", 1)]
                else:
                    company, title = "WeWorkRemotely Employer", raw_title
                if not is_target_role(title, desc):
                    continue
                if not is_india_or_global_remote(region, desc, default_global=True):
                    continue
                if not passes_tech_stack_filter(title, desc):
                    continue
                if not passes_scam_check(link, desc):
                    continue
                sal, sal_type = format_salary("", desc)
                results.append({
                    "company": company,
                    "domain": "weworkremotely.com",
                    "title": title,
                    "salary": sal,
                    "salaryType": sal_type,
                    "remoteScope": region,
                    "applyUrl": link,
                    "directUrl": link,
                    "atsSource": "WeWorkRemotely",
                    "verificationStatus": "Verified",
                    "verificationNote": "We Work Remotely public RSS feed",
                    "dateAdded": TODAY_IST,
                    "keywords": extract_keywords(title, desc),
                    "jdSummary": desc[:320] + ("..." if len(desc) > 320 else "")
                })
        except Exception:
            continue
    return results


def fetch_workingnomads():
    results = []
    try:
        r = requests.get("https://www.workingnomads.com/api/exposed_jobs/", headers=HEADERS, timeout=12)
        if r.status_code != 200:
            return results
        for j in r.json():
            title = html.unescape(j.get("title", ""))
            company = html.unescape(j.get("company_name", "Unknown"))
            loc = (j.get("location") or "").strip() or "Remote - Worldwide"
            desc = clean_html(j.get("description", ""))
            link = j.get("url", "")
            if not is_target_role(title, desc):
                continue
            if not is_india_or_global_remote(loc, desc, default_global=True):
                continue
            if not passes_tech_stack_filter(title, desc):
                continue
            if not passes_scam_check(link, desc):
                continue
            sal, sal_type = format_salary("", desc)
            results.append({
                "company": company,
                "domain": urlparse(link).netloc.replace("www.", ""),
                "title": title,
                "salary": sal,
                "salaryType": sal_type,
                "remoteScope": loc,
                "applyUrl": link,
                "directUrl": link,
                "atsSource": "WorkingNomads",
                "verificationStatus": "Verified",
                "verificationNote": "Working Nomads public remote feed",
                "dateAdded": TODAY_IST,
                "keywords": extract_keywords(title, desc),
                "jdSummary": desc[:320] + ("..." if len(desc) > 320 else "")
            })
    except Exception:
        pass
    return results


def fetch_remotive():
    results = []
    for cat in ("devops-sysadmin", "customer-support", "all-others"):
        try:
            r = requests.get(f"https://remotive.com/api/remote-jobs?category={cat}&limit=60", headers=HEADERS, timeout=10)
            if r.status_code != 200:
                continue
            for j in r.json().get("jobs", []):
                title = j.get("title", "")
                loc = (j.get("candidate_required_location") or "").strip() or "Remote - Worldwide"
                desc = clean_html(j.get("description", ""))
                link = j.get("url", "")
                company = j.get("company_name", "Unknown")
                if not is_target_role(title, desc):
                    continue
                if not is_india_or_global_remote(loc, desc, default_global=True):
                    continue
                if not passes_tech_stack_filter(title, desc):
                    continue
                if not passes_scam_check(link, desc):
                    continue
                sal, sal_type = format_salary(j.get("salary"), desc)
                results.append({
                    "company": company,
                    "domain": urlparse(link).netloc.replace("www.", ""),
                    "title": title,
                    "salary": sal,
                    "salaryType": sal_type,
                    "remoteScope": loc,
                    "applyUrl": link,
                    "directUrl": link,
                    "atsSource": "Remotive",
                    "verificationStatus": "Verified",
                    "verificationNote": "Remotive curated remote board",
                    "dateAdded": TODAY_IST,
                    "keywords": extract_keywords(title, desc),
                    "jdSummary": desc[:320] + ("..." if len(desc) > 320 else "")
                })
        except Exception:
            continue
    return results


def fetch_jobicy():
    results = []
    for tag in ("sysadmin", "devops", "security", "support", "cloud", "network", "helpdesk", "soc"):
        try:
            r = requests.get(f"https://jobicy.com/api/v2/remote-jobs?count=50&tag={tag}", headers=HEADERS, timeout=10)
            if r.status_code != 200:
                continue
            for j in r.json().get("jobs", []):
                title = html.unescape(j.get("jobTitle", ""))
                loc = (j.get("jobGeo") or "").strip()
                if loc and "remote" not in loc.lower():
                    loc = f"Remote - {loc}"
                elif not loc:
                    loc = "Remote - Worldwide"
                desc = clean_html(j.get("jobDescription") or j.get("jobExcerpt") or "")
                link = j.get("url", "")
                company = html.unescape(j.get("companyName", "Unknown"))
                min_s, max_s, cur = j.get("annualSalaryMin"), j.get("annualSalaryMax"), j.get("salaryCurrency") or "USD"
                if not passes_salary_floor(min_s, max_s, cur):
                    continue
                if not is_target_role(title, desc):
                    continue
                if not is_india_or_global_remote(loc, desc, default_global=True):
                    continue
                if not passes_tech_stack_filter(title, desc):
                    continue
                if not passes_scam_check(link, desc):
                    continue
                raw_sal = format_numeric_salary(min_s, max_s, cur, "YEAR") if (min_s or max_s) else ""
                sal, sal_type = format_salary(raw_sal, desc)
                results.append({
                    "company": company,
                    "domain": urlparse(link).netloc.replace("www.", ""),
                    "title": title,
                    "salary": sal,
                    "salaryType": sal_type,
                    "remoteScope": loc,
                    "applyUrl": link,
                    "directUrl": link,
                    "atsSource": "Jobicy",
                    "verificationStatus": "Verified",
                    "verificationNote": "Jobicy remote feed",
                    "dateAdded": TODAY_IST,
                    "keywords": extract_keywords(title, desc),
                    "jdSummary": desc[:320] + ("..." if len(desc) > 320 else "")
                })
        except Exception:
            continue
    return results


def fetch_india_portals_jsearch():
    api_key = os.environ.get("RAPIDAPI_KEY", "").strip()
    if not api_key:
        print("RAPIDAPI_KEY not set — skipping Indeed.in / Naukri (JSearch).")
        return []

    results = []
    queries = [
        "Microsoft 365 System Administrator remote India",
        "Tier 2 Tier 3 Help Desk Infrastructure Support remote India",
        "SOC Analyst Security Operations remote India",
        "IT Support Team Lead Infrastructure Manager remote India"
    ]
    jsearch_headers = {
        "X-RapidAPI-Key": api_key,
        "X-RapidAPI-Host": "jsearch.p.rapidapi.com",
    }

    for q in queries:
        try:
            r = requests.get(
                "https://jsearch.p.rapidapi.com/search",
                headers=jsearch_headers,
                params={
                    "query": q,
                    "page": "1",
                    "num_pages": "1",
                    "country": "in",
                    "remote_jobs_only": "true",
                    "date_posted": "week",
                },
                timeout=15,
            )
            if r.status_code != 200:
                print(f"JSearch HTTP {r.status_code} for query: {q}")
                continue

            for j in r.json().get("data", []):
                title = j.get("job_title", "")
                company = j.get("employer_name", "Unknown")
                desc = clean_html(j.get("job_description", ""))
                link = j.get("job_apply_link", "")
                publisher = (j.get("job_publisher") or "Google Jobs").strip()

                is_remote = j.get("job_is_remote", False)
                city = j.get("job_city") or ""
                loc = f"Remote - {city}, India" if city else "Remote - India"
                if not is_remote and "remote" not in f"{title} {desc[:400]}".lower():
                    continue

                min_s = j.get("job_min_salary")
                max_s = j.get("job_max_salary")
                cur = j.get("job_salary_currency") or "INR"
                per = j.get("job_salary_period") or "YEAR"
                if not passes_salary_floor(min_s, max_s, cur):
                    continue
                if not is_target_role(title, desc):
                    continue
                if not is_india_or_global_remote(loc, desc, default_global=False):
                    continue
                if not passes_tech_stack_filter(title, desc):
                    continue
                if not passes_scam_check(link, desc):
                    continue

                raw_sal = format_numeric_salary(min_s, max_s, cur, per) if (min_s or max_s) else ""
                sal, sal_type = format_salary(raw_sal, desc)
                emp_site = j.get("employer_website") or link
                domain = urlparse(emp_site).netloc.replace("www.", "") or urlparse(link).netloc.replace("www.", "")

                results.append({
                    "company": company,
                    "domain": domain,
                    "title": title,
                    "salary": sal,
                    "salaryType": sal_type,
                    "remoteScope": loc,
                    "applyUrl": link,
                    "directUrl": link,
                    "atsSource": f"{publisher} (via JSearch)",
                    "verificationStatus": "Verified",
                    "verificationNote": f"Indexed on {publisher} (India Remote) via JSearch",
                    "dateAdded": TODAY_IST,
                    "keywords": extract_keywords(title, desc),
                    "jdSummary": desc[:320] + ("..." if len(desc) > 320 else ""),
                })
        except Exception as e:
            print(f"JSearch error for '{q}': {e}")
            continue
    return results


# --- DIRECT ATS BOARDS ---

def fetch_greenhouse_board(board):
    results = []
    try:
        url = f"https://boards-api.greenhouse.io/v1/boards/{board}/jobs?content=true"
        r = requests.get(url, headers=HEADERS, timeout=8)
        if r.status_code != 200:
            return results
        for j in r.json().get("jobs", []):
            title = j.get("title", "")
            loc = (j.get("location") or {}).get("name", "")
            desc = clean_html(j.get("content", ""))
            link = j.get("absolute_url", "")
            if not is_target_role(title, desc):
                continue
            if not is_india_or_global_remote(loc, desc, default_global=False):
                continue
            if not passes_tech_stack_filter(title, desc):
                continue
            if not passes_scam_check(link, desc):
                continue
            company = board.replace("-", " ").title()
            sal, sal_type = format_salary("", desc)
            results.append({
                "company": company,
                "domain": f"{board}.com",
                "title": title,
                "salary": sal,
                "salaryType": sal_type,
                "remoteScope": loc or "Remote - India",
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
        pass
    return results


def fetch_ashby_board(board):
    results = []
    try:
        url = f"https://api.ashbyhq.com/posting-api/job-board/{board}"
        r = requests.get(url, headers=HEADERS, timeout=8)
        if r.status_code != 200:
            return results
        for j in r.json().get("jobs", []):
            title = j.get("title", "")
            loc = j.get("location", "")
            is_remote = j.get("isRemote", False)
            if is_remote and "remote" not in loc.lower():
                loc = f"Remote - {loc}" if loc else "Remote - Global"
            desc = clean_html(j.get("descriptionPlain") or j.get("descriptionHtml") or "")
            link = j.get("jobUrl") or j.get("applyUrl") or ""
            if not is_target_role(title, desc):
                continue
            if not is_india_or_global_remote(loc, desc, default_global=False):
                continue
            if not passes_tech_stack_filter(title, desc):
                continue
            if not passes_scam_check(link, desc):
                continue
            company = board.replace("-", " ").title()
            comp_str = ""
            comp_obj = j.get("compensation") or {}
            if isinstance(comp_obj, dict) and comp_obj.get("compensationTierSummary"):
                comp_str = comp_obj.get("compensationTierSummary")
            sal, sal_type = format_salary(comp_str, desc)
            results.append({
                "company": company,
                "domain": f"{board}.com",
                "title": title,
                "salary": sal,
                "salaryType": sal_type,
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
        pass
    return results


def fetch_lever_board(board):
    results = []
    try:
        url = f"https://api.lever.co/v0/postings/{board}?mode=json"
        r = requests.get(url, headers=HEADERS, timeout=8)
        if r.status_code != 200:
            return results
        for j in r.json():
            title = j.get("text", "")
            cats = j.get("categories") or {}
            loc = cats.get("location", "")
            workplace = (j.get("workplaceType") or "").lower()
            if workplace == "remote" and "remote" not in loc.lower():
                loc = f"Remote - {loc}" if loc else "Remote - Global"
            desc = clean_html(j.get("descriptionPlain") or j.get("description") or "")
            link = j.get("hostedUrl") or j.get("applyUrl") or ""
            if not is_target_role(title, desc):
                continue
            if not is_india_or_global_remote(loc, desc, default_global=False):
                continue
            if not passes_tech_stack_filter(title, desc):
                continue
            if not passes_scam_check(link, desc):
                continue
            company = board.replace("-", " ").title()
            sal_range = j.get("salaryRange") or {}
            raw_sal = ""
            if isinstance(sal_range, dict) and (sal_range.get("min") or sal_range.get("max")):
                raw_sal = format_numeric_salary(
                    sal_range.get("min"),
                    sal_range.get("max"),
                    sal_range.get("currency") or "USD",
                    sal_range.get("interval") or "YEAR",
                )
            sal, sal_type = format_salary(raw_sal, desc)
            results.append({
                "company": company,
                "domain": f"{board}.com",
                "title": title,
                "salary": sal,
                "salaryType": sal_type,
                "remoteScope": loc,
                "applyUrl": link,
                "directUrl": link,
                "atsSource": "Lever",
                "verificationStatus": "Verified",
                "verificationNote": f"Official Lever ATS ({board}) + HTTP 200 checked",
                "dateAdded": TODAY_IST,
                "keywords": extract_keywords(title, desc),
                "jdSummary": desc[:320] + ("..." if len(desc) > 320 else "")
            })
    except Exception:
        pass
    return results


def fetch_smartrecruiters_board(company_id):
    results = []
    try:
        url = f"https://api.smartrecruiters.com/v1/companies/{company_id}/postings?limit=100"
        r = requests.get(url, headers=HEADERS, timeout=8)
        if r.status_code != 200:
            return results
        for j in r.json().get("content", []):
            title = j.get("name", "")
            loc_obj = j.get("location") or {}
            is_remote = loc_obj.get("remote", False)
            country = (loc_obj.get("country") or "").upper()
            city = loc_obj.get("city") or ""
            loc_parts = []
            if is_remote:
                loc_parts.append("Remote")
            if city:
                loc_parts.append(city)
            if country == "IN":
                loc_parts.append("India")
            elif country:
                loc_parts.append(country)
            loc = " - ".join(loc_parts) if loc_parts else ""
            if not is_target_role(title):
                continue
            if not is_india_or_global_remote(loc, title, default_global=False):
                continue
            posting_id = j.get("id", "")
            link = f"https://jobs.smartrecruiters.com/{company_id}/{posting_id}"
            company_name = (j.get("company") or {}).get("name") or company_id
            desc = f"{title} at {company_name} ({loc}). Department: {(j.get('department') or {}).get('label', 'IT')}."
            if not passes_tech_stack_filter(title, desc):
                continue
            if not passes_scam_check(link, desc):
                continue
            sal, sal_type = format_salary("", desc)
            results.append({
                "company": company_name,
                "domain": f"{re.sub(r'[^a-z0-9]', '', company_id.lower())}.com",
                "title": title,
                "salary": sal,
                "salaryType": sal_type,
                "remoteScope": loc,
                "applyUrl": link,
                "directUrl": link,
                "atsSource": "SmartRecruiters",
                "verificationStatus": "Verified",
                "verificationNote": f"Official SmartRecruiters ATS ({company_id}) + HTTP 200 checked",
                "dateAdded": TODAY_IST,
                "keywords": extract_keywords(title, desc),
                "jdSummary": desc
            })
    except Exception:
        pass
    return results


def fetch_all_sources():
    candidates = []
    source_counts = {}

    tasks = []
    with ThreadPoolExecutor(max_workers=16) as executor:
        tasks.append((executor.submit(fetch_himalayas_search), "Himalayas"))
        tasks.append((executor.submit(fetch_remoteok), "RemoteOK"))
        tasks.append((executor.submit(fetch_weworkremotely), "WeWorkRemotely"))
        tasks.append((executor.submit(fetch_workingnomads), "WorkingNomads"))
        tasks.append((executor.submit(fetch_remotive), "Remotive"))
        tasks.append((executor.submit(fetch_jobicy), "Jobicy"))
        tasks.append((executor.submit(fetch_india_portals_jsearch), "Indeed/Naukri"))

        for b in GREENHOUSE_BOARDS:
            tasks.append((executor.submit(fetch_greenhouse_board, b), "Greenhouse"))
        for b in ASHBY_BOARDS:
            tasks.append((executor.submit(fetch_ashby_board, b), "Ashby"))
        for b in LEVER_BOARDS:
            tasks.append((executor.submit(fetch_lever_board, b), "Lever"))
        for b in SMARTRECRUITERS_BOARDS:
            tasks.append((executor.submit(fetch_smartrecruiters_board, b), "SmartRecruiters"))

        for fut, src in tasks:
            try:
                res = fut.result()
                candidates.extend(res)
                source_counts[src] = source_counts.get(src, 0) + len(res)
            except Exception:
                continue

    print("Candidates by source:", source_counts)
    return candidates


def main():
    existing_jobs = load_json(JOBS_FILE, [])
    seen_keys = set(load_json(SEEN_FILE, []))

    seen_role_keys = set()
    for k in seen_keys:
        parts = k.split("|")
        if len(parts) >= 2:
            seen_role_keys.add(f"{parts[0]}|{parts[1]}")

    cleaned_existing = []
    existing_role_keys = set()
    for ej in existing_jobs:
        summary = clean_html(ej.get("jdSummary", ""))
        ej["jdSummary"] = summary
        # Strip old hardcoded placeholder salary bands
        if ej.get("salaryType") == "Est. Band" or "(Est. Band)" in str(ej.get("salary", "")):
            extracted = extract_salary_from_text(summary)
            if extracted:
                ej["salary"] = extracted
                ej["salaryType"] = "Published"
            else:
                ej["salary"] = "Unlisted"
                ej["salaryType"] = "Unlisted"

        company = ej.get("company", "")
        title = ej.get("title", "")
        url = ej.get("applyUrl", "")
        loc = ej.get("remoteScope", "")
        role_key = make_role_key(company, title)
        full_key = make_dedupe_key(company, title, url)
        seen_keys.add(full_key)
        seen_role_keys.add(role_key)
        if role_key in existing_role_keys:
            continue
        is_dynamic = ej.get("atsSource") in ("Himalayas", "RemoteOK", "WeWorkRemotely", "WorkingNomads", "Remotive", "Jobicy")
        if (
            is_target_role(title, summary)
            and is_india_or_global_remote(loc, summary, default_global=is_dynamic)
            and passes_tech_stack_filter(title, summary)
        ):
            existing_role_keys.add(role_key)
            cleaned_existing.append(ej)

    print(f"Retained {len(cleaned_existing)} of {len(existing_jobs)} existing jobs.")
    candidates = fetch_all_sources()
    print(f"Total raw matching candidates across all 11 sources: {len(candidates)}")

    unique_candidates = []
    batch_role_keys = set()
    for job in candidates:
        role_key = make_role_key(job["company"], job["title"])
        full_key = make_dedupe_key(job["company"], job["title"], job["applyUrl"])
        if full_key in seen_keys or role_key in seen_role_keys or role_key in batch_role_keys:
            continue
        batch_role_keys.add(role_key)
        unique_candidates.append((score_job(job), full_key, role_key, job))

    unique_candidates.sort(key=lambda x: x[0], reverse=True)

    added = []
    company_counts = {}
    salary_cache = {}
    salary_lookups_used = 0

    for _, full_key, role_key, job in unique_candidates:
        if len(added) >= MAX_NEW_PER_RUN:
            break
        comp_norm = re.sub(r"[^a-z0-9]", "", (job["company"] or "").lower())
        if company_counts.get(comp_norm, 0) >= MAX_PER_COMPANY_PER_RUN:
            continue
        ok, status_note = verify_live_url(job["applyUrl"])
        if not ok:
            print(f"Skipped dead/blocked link: {job['company']} - {job['title']} ({status_note})")
            continue
        job["linkCheckStatus"] = status_note

        # If salary is Unlisted, try employee-reported estimate (Glassdoor/Indeed/etc.) via JSearch
        if job.get("salaryType") == "Unlisted" and salary_lookups_used < MAX_SALARY_LOOKUPS_PER_RUN:
            est_sal, est_type = lookup_company_salary_estimate(
                job["company"], job["title"], job["remoteScope"], salary_cache
            )
            salary_lookups_used += 1
            if est_sal:
                job["salary"] = est_sal
                job["salaryType"] = est_type

        added.append(job)
        seen_keys.add(full_key)
        seen_role_keys.add(role_key)
        company_counts[comp_norm] = company_counts.get(comp_norm, 0) + 1
        print(f"Added: {job['company']} — {job['title']} | {job['salary']} [{job['salaryType']}]")
        time.sleep(0.15)

    updated_pool = (added + cleaned_existing)[:MAX_POOL_SIZE]
    save_json(JOBS_FILE, updated_pool)
    save_json(SEEN_FILE, sorted(seen_keys))
    print(f"Done. Added {len(added)} new verified jobs today ({TODAY_IST}). Total pool: {len(updated_pool)}.")


if __name__ == "__main__":
    main()
