import datetime
import html
import json
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse
import requests

MAX_NEW_PER_RUN = 10
MAX_PER_COMPANY_PER_RUN = 2
MAX_POOL_SIZE = 150
JOBS_FILE = "jobs.json"
SEEN_FILE = "seen_jobs.json"

IST = datetime.timezone(datetime.timedelta(hours=5, minutes=30))
TODAY_IST = datetime.datetime.now(IST).strftime("%Y-%m-%d")

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Accept": "application/json, text/html;q=0.9,*/*;q=0.8",
}

BOT_WALLED_DOMAINS = (
    "indeed.co.in", "in.indeed.com", "indeed.com", "naukri.com", "linkedin.com"
)

TITLE_INCLUDE = [
    "system admin", "sysadmin", "systems engineer", "system engineer", "infrastructure",
    "m365", "microsoft 365", "office 365", "entra", "intune", "active directory",
    "windows server", "vmware", "hyper-v", "veeam", "endpoint", "workplace",
    "it operations", "it engineer", "it specialist", "it support", "it manager",
    "it administrator", "it analyst", "it systems", "corporate it", "enterprise it",
    "network engineer", "network admin", "firewall", "cloud engineer", "cloud operations",
    "cloud support", "cloud admin", "azure", "security engineer", "cybersecurity",
    "security analyst", "security operations", "soc analyst", "iam", "identity",
    "technical support", "support engineer", "escalation", "service delivery",
    "desktop engineer", "google workspace", "helpdesk", "service desk", "mdm", "mac admin"
]

TITLE_EXCLUDE = [
    "software engineer", "software developer", "developer", "programmer", "swe",
    "backend", "back-end", "frontend", "front-end", "full stack", "fullstack", "full-stack",
    "ios", "android", "mobile", "data engineer", "data scientist", "machine learning",
    "ml engineer", "ai engineer", "qa engineer", "test engineer", "sdet", "automation qa",
    "firmware", "embedded", "blockchain", "web developer", "kernel",
    "linux admin", "linux engineer", "linux systems", "unix admin", "rhel",
    "product manager", "product lead", "product owner", "program manager",
    "sales", "account executive", "recruiter", "marketing", "designer",
    "copywriter", "legal", "counsel", "intern", "internship", "hr ",
    "human resources", "finance", "accounting", "customer success", "sdr", "bdr"
]

PRIORITY_KEYWORDS = [
    "microsoft 365", "m365", "entra", "azure ad", "intune", "active directory",
    "windows server", "vmware", "hyper-v", "veeam", "firewall", "fortinet",
    "sophos", "vpn", "exchange", "sharepoint", "conditional access", "mfa", "gpo",
    "dns", "dhcp", "cloudflare", "google workspace", "addigy", "jamf", "keeper",
    "soc 2", "iso 27001", "azure", "aws", "siem", "edr", "iam", "itsm", "okta",
    "servicenow", "zendesk", "endpoint", "mdm", "sso", "saml"
]

WINDOWS_IT_SIGNALS = [
    "windows", "microsoft 365", "m365", "office 365", "o365", "active directory",
    "entra", "azure ad", "intune", "google workspace", "macos", "jamf", "addigy",
    "okta", "firewall", "fortinet", "sophos", "palo alto", "vmware", "hyper-v",
    "veeam", "exchange", "sharepoint", "endpoint", "mdm", "helpdesk", "service desk",
    "itsm", "servicenow", "jira service", "cloudflare", "keeper", "1password", "workplace",
    "iam", "sso", "saml", "azure", "aws", "siem", "edr", "soc 2", "iso 27001",
    "technical support", "troubleshooting", "ticketing", "zendesk", "network"
]

LINUX_ONLY_SIGNALS = [
    "linux", "ubuntu", "rhel", "red hat", "redhat", "centos", "debian", "unix", "kernel"
]

CODING_HEAVY_SIGNALS = [
    "software development", "software engineering", "writing production code",
    "production code", "data structures and algorithms", "algorithms and data structures",
    "coding interview", "full-stack", "full stack", "backend development",
    "frontend development", "microservices", "golang", "ruby on rails",
    "c++", "rust ", "react", "angular", "vue.js", "node.js", "typescript",
    "java ", "spring boot", "django", "flask", "kotlin", "swift", "object-oriented"
]

FOREIGN_LOCATIONS = [
    "united states", "usa", "u.s.", "us only", "americas", "north america", "latam",
    "latin america", "canada", "mexico", "brazil", "colombia", "argentina", "chile",
    "peru", "costa rica", "uk", "united kingdom", "london", "ireland", "dublin",
    "europe", "emea", "eu only", "germany", "berlin", "munich", "france", "paris",
    "spain", "madrid", "barcelona", "italy", "netherlands", "amsterdam", "poland",
    "portugal", "sweden", "switzerland", "belgium", "austria", "czech", "romania",
    "ukraine", "israel", "tel aviv", "japan", "tokyo", "korea", "seoul", "china",
    "taiwan", "
