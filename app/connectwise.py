"""ConnectWise PSA (Manage): find the ticket behind a firewall change, and who worked on it.

Read-only. For each changed firewall the client's time entries and tickets between the two backups are
scored against what changed. A ticket is only ever a suggestion: ConnectWise doesn't record firewall
changes, so the report says whether a match is likely or only possible.
"""
import base64
import logging
import re
import time
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from difflib import SequenceMatcher
from urllib.parse import quote

import httpx

from . import config
from .normalize import SECRET_VALUE

log = logging.getLogger("fwbackup")

MAX_TICKETS = 3
LIKELY, POSSIBLE = 7, 4
WINDOW_MARGIN = timedelta(hours=1)      # work that started just before the previous backup


class ConnectWiseError(Exception):
    pass


# -- API client --------------------------------------------------------------------
class ConnectWiseClient:
    def __init__(self, http=None):
        self.http = http or httpx.Client(timeout=30)
        self.base = f"https://{config.CW_SITE}/v4_6_release/apis/3.0"
        login = f"{config.CW_COMPANY_ID}+{config.CW_PUBLIC_KEY}:{config.CW_PRIVATE_KEY}"
        self.headers = {"Authorization": "Basic " + base64.b64encode(login.encode()).decode(),
                        "clientId": config.CW_CLIENT_ID, "Accept": "application/json"}

    def get_all(self, path, params, page_size=1000, max_pages=20):
        out = []
        for page in range(1, max_pages + 1):
            rows = self._get(path, {**params, "page": page, "pageSize": page_size})
            out.extend(rows)
            if len(rows) < page_size:
                return out
        log.warning("ConnectWise %s: stopped after %d records", path, len(out))
        return out

    def _get(self, path, params):
        for attempt in range(4):
            try:
                r = self.http.get(self.base + path, params=params, headers=self.headers)
            except httpx.HTTPError as e:
                if attempt == 3:
                    raise ConnectWiseError(f"Couldn't reach ConnectWise: {e.__class__.__name__}") from e
                time.sleep(2 ** attempt)
                continue
            if (r.status_code == 429 or r.status_code >= 500) and attempt < 3:
                try:
                    wait = float(r.headers.get("Retry-After", ""))
                except ValueError:
                    wait = 2 ** attempt
                time.sleep(min(wait, 30))
                continue
            if r.status_code in (401, 403):
                raise ConnectWiseError(f"ConnectWise refused {path} ({r.status_code}): check the API keys, the "
                                       "client ID and the API member's security role")
            if r.status_code != 200:
                raise ConnectWiseError(f"ConnectWise {path} failed ({r.status_code})")
            return r.json()

    def companies(self):
        return self.get_all("/company/companies", {
            "conditions": "deletedFlag = false", "fields": "id,identifier,name", "orderBy": "id"})

    def time_entries(self, company_id, start, end):
        return self.get_all("/time/entries", {
            "conditions": f"company/id = {int(company_id)} and timeStart >= [{_cw_time(start)}] "
                          f"and timeStart <= [{_cw_time(end)}]",
            "fields": "id,chargeToId,chargeToType,member,timeStart,actualHours,notes,ticket,ticketStatus",
            "orderBy": "id"})

    def tickets(self, company_id, start, end):
        return self.get_all("/service/tickets", {
            "conditions": f"company/id = {int(company_id)} and lastUpdated >= [{_cw_time(start)}] "
                          f"and lastUpdated <= [{_cw_time(end)}]",
            "fields": "id,summary,status,owner,resources", "orderBy": "id"})


def _cw_time(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ticket_url(ticket_id):
    site = re.sub(r"^api-", "", config.CW_SITE)
    return (f"https://{site}/v4_6_release/services/system_io/Service/fv_sr100_request.rails"
            f"?service_recid={int(ticket_id)}&companyName={quote(config.CW_COMPANY_ID)}")


# -- Sophos client -> ConnectWise company --------------------------------------------
_LEGAL = {"inc", "llc", "ltd", "corp", "corporation", "co", "company", "pa", "pc", "llp", "pllc", "the"}


def _name_tokens(name):
    words = re.sub(r"[^a-z0-9]+", " ", (name or "").lower().replace("&", " and ").replace("'", "")).split()
    return [w for w in words if w not in _LEGAL] or words


def parse_company_map(text):
    """Settings lines of 'Sophos client name = ConnectWise company name, ID or number'."""
    out = {}
    for line in (text or "").splitlines():
        left, sep, right = line.partition("=")
        if sep and left.strip() and right.strip():
            out[" ".join(left.lower().split())] = right.strip()
    return out


def match_company(client_name, companies, overrides=None):
    """The ConnectWise company for a Sophos client, or None unless exactly one fits."""
    wanted = (overrides or {}).get(" ".join((client_name or "").lower().split()))
    if wanted:
        w = wanted.lower()
        return next((c for c in companies if w in (str(c["id"]), (c.get("identifier") or "").lower(),
                                                    (c.get("name") or "").lower())), None)
    toks = _name_tokens(client_name)
    if not toks:
        return None
    joined = "".join(toks)
    named = [(c, _name_tokens(c.get("name"))) for c in companies]
    exact = [c for c, t in named if "".join(t) == joined]
    if exact:
        return exact[0] if len(exact) == 1 else None
    # one name is a longer form of the other ("Acme Health" / "Acme Health Partners")
    part = [c for c, t in named if min(len(t), len(toks)) >= 2 and (set(t) <= set(toks) or set(toks) <= set(t))]
    if part:
        return part[0] if len(part) == 1 else None
    close = [c for c, t in named if t and SequenceMatcher(None, "".join(t), joined).ratio() >= 0.92]
    return close[0] if len(close) == 1 else None


# -- text safety ------------------------------------------------------------------------
_CRED = r"(?:pass(?:word|code|phrase|wd)?s?|pwd|pw|psk|pre-?shared[ -]?keys?|shared secret|secret|pin|otp|token|" \
        r"(?:api|private|access|unlock|license|recovery)[ -]?(?:key|code)s?|credentials?|community string)"
_CRED_WORD = re.compile(rf"(?i)\b(?:{_CRED}|log[ -]?in (?:is|with|as)|username)\b")
_CRED_VALUE = re.compile(rf"(?i)\b({_CRED})\b(\s*(?:is|was|to|[:=])\s*|\s+(?=\S*\d))(\S+)")
_LONG_TOKEN = re.compile(r"\b(?=[A-Za-z0-9+/_=-]*\d)(?=[A-Za-z0-9+/_=-]*[A-Za-z])[A-Za-z0-9+/_=-]{24,}")


def _mask(text):
    text = re.sub(r"!\[.*?\]\([^)]*\)", "", text or "", flags=re.S)                       # inline images
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)                                   # markdown links
    text = re.sub(r"-----BEGIN .*?(?:-----END [^-]*-----|$)", "[removed]", text, flags=re.S)
    text = re.sub(r"(https?://[^/\s?#@]+)(?:[/?#]\S*)", r"\1/…", text)                    # links can carry tokens
    text = _CRED_VALUE.sub(r"\1 [removed]", text)
    text = _LONG_TOKEN.sub("[removed]", text)
    return re.sub(r"\\([\\.\[\]_*-])", r"\1", text).replace("**", "")


def safe_title(text):
    return _clip(" ".join(_mask(text).split()), 200)


def safe_sentences(text):
    """Note text as sentences, leaving out any that talk about credentials."""
    out = []
    for line in _mask(text).splitlines():
        line = line.strip().lstrip("-*•# ").strip()
        for s in re.split(r"(?<=[.!?;])\s+(?=[A-Z0-9])", line):
            s = " ".join(s.split())
            if s and not _CRED_WORD.search(s) and not SECRET_VALUE.search(s) and "[removed]" not in s:
                out.append(s)
    return out


def _clip(s, n):
    return s if len(s) <= n else s[:n].rsplit(" ", 1)[0].rstrip(" ,.;") + "…"


# -- scoring ---------------------------------------------------------------------------------
_FIREWALL = re.compile(r"(?i)\b(firewalls?|sophos|xgs?\d*|sfos)\b")
# "allowed" and "blocked" are left out: notes mostly use them for what a log showed, not for a change
_ACTION = re.compile(r"(?i)\b(add(?:ed|ing)?|creat(?:ed|e|ing)|updat(?:ed|ing)|changed|changing|(?:firewall|rule|policy|config\w*) changes?|configur(?:ed|e|ing)|"
                     r"modif(?:ied|y)|remov(?:ed|e|ing)|delet(?:ed|e|ing)|enabl(?:ed|e|ing)|disabl(?:ed|e|ing)|"
                     r"whitelist(?:ed)?|allow-?listed|open(?:ed|ing)|"
                     r"forward(?:ed|ing)?|replac(?:ed|e|ing)|mov(?:ed|ing)|set up|setup|migrat(?:ed|e|ing))\b")
_TOPICS = [
    (r"^WebFilter|^ApplicationFilter|URLGroup|^FQDNHost",
     r"web ?(site|filter|policy|protection|exception)|filtering|url|categor(y|ies)|exceptions?|allow(ed)?[ -]?list|"
     r"white ?list|unblock|site"),
    (r"^FirewallRule", r"(firewall|access) rules?|rules?|ports? \d+|open(ed)? ports?|geo-?block|traffic"),
    (r"^NATRule", r"nat|port[ -]?forward(ing|ed)?|dnat|snat|ports? \d+"),
    (r"VPN|IPSec|SSLTunnel|^REDDevice", r"vpn|ipsec|tunnels?|site[ -]to[ -]site|remote access|red"),
    (r"^DHCP", r"dhcp|reservations?|static (ip|mapping|lease)s?|scopes?|leases?"),
    (r"^DNS", r"dns"),
    (r"^Interface|^VLAN|^Alias|^Zone|^LAG|^Bridge", r"vlans?|interfaces?|wan|isp|circuit|static ip|zones?"),
    (r"^Gateway|Route|^SDWAN", r"gateways?|rout(e|es|ing)|sd-?wan|failover|isp|circuit"),
    (r"^User|^Group|Authentication|^Administration|^AdminSettings", r"users?|accounts?|vpn|mfa|admin|onboard\w*|offboard\w*"),
    (r"^IPS|^ATP|^DoS", r"ips|intrusion|threat|dos"),
    (r"^Wireless", r"wi-?fi|wireless|ssid"),
    (r"^WAF", r"waf|web server|reverse proxy"),
    (r"Certificate", r"certificates?|ssl"),
]
_TOPICS = [(re.compile(t), re.compile(rf"(?i)\b(?:{w})\b")) for t, w in _TOPICS]
# object names that say nothing about which ticket it was
_GENERIC = {"any", "lan", "wan", "dmz", "vpn", "wifi", "http", "https", "dns", "dhcp", "none", "default", "guest",
            "internet", "admin", "internet access", "settings", "(settings)", "enable", "disable", "accept", "drop",
            "network", "firewall", "sophos", "allow all", "deny all", "traffic", "users", "server", "office",
            "medium", "low", "high", "static", "dynamic", "manual", "bottom", "top", "after", "before",
            "0.0.0.0", "255.255.255.0", "255.255.255.255"}
_ADDRESS = re.compile(r"\b(?:\d{1,3}(?:\.\d{1,3}){3}|(?:[a-z0-9-]+\.)+[a-z]{2,}|(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2})\b", re.I)


def _mentions(term, text):
    return re.search(rf"(?<![A-Za-z0-9]){re.escape(term)}(?![A-Za-z0-9])", text, re.I) is not None


def change_terms(changes):
    """Names, addresses and domains from the changes that would be telling if a ticket mentions them."""
    terms = set()
    for c in changes:
        key = re.sub(r"\s*\(\d+\)$", "", c["key"]).strip()
        if len(key) >= 5 and not key.startswith("#") and not key.isdigit():
            terms.add(key.lower())
        texts = [c["key"]] + [v for _, v in c.get("summary", [])]
        for f in c.get("fields", []):
            # only what was added or taken out of a list, not everything that stayed in it
            old, new = set(re.split(r",\s*", f["old"])), set(re.split(r",\s*", f["new"]))
            texts += old ^ new
        for t in texts:
            terms.update(a.lower() for a in _ADDRESS.findall(t or ""))
    return {t for t in terms if t not in _GENERIC}


def _name_hints(fw, client_name):
    """What tells this firewall apart from the client's others: its serial, full name, or a site word in it."""
    client = set(_name_tokens(client_name))
    hints = {str(fw.get(k)).lower() for k in ("serial", "name", "hostname") if len(str(fw.get(k) or "")) >= 5}
    for k in ("name", "hostname"):
        for w in re.split(r"[^A-Za-z0-9]+", fw.get(k) or ""):
            w = w.lower()
            if len(w) >= 4 and w not in client and w not in _GENERIC and not re.fullmatch(r"xgs?\d*|main|\d+", w):
                hints.add(w)
    return hints - _GENERIC


def score_text(text, changes, fw, client_name):
    """(score, reasons) for how well one ticket's text fits one firewall's changes."""
    score, reasons = 0, []
    about_fw = bool(_FIREWALL.search(text))
    hits = sorted((t for t in change_terms(changes) if _mentions(t, text)), key=len, reverse=True)
    if hits:
        score += min(4 + 2 * (len(hits) - 1), 8)
        reasons.append("mentions " + ", ".join(hits[:3]))
    if about_fw:
        score += 2
    topics = [w for t, w in _TOPICS if any(t.search(c["type"]) for c in changes)]
    parts = re.split(r"(?<=[.!?;])\s+|\n", text)
    if any(_ACTION.search(p) and (_FIREWALL.search(p) or any(w.search(p) for w in topics)) for p in parts):
        score += 2
        reasons.append("describes a firewall change" if about_fw else "describes a similar change")
    if any(w.search(text) for w in topics):
        score += 1
        if not hits:
            reasons.append("same kind of setting")
    if any(_mentions(h, text) for h in _name_hints(fw, client_name)):
        score += 2
        reasons.append("names this firewall or site")
    if not (about_fw or hits):
        return 0, []
    return score, reasons


def summarize(entries, changes, fw, client_name):
    """A short account of the work from the notes that fit the change best."""
    ranked = sorted(entries, key=lambda e: score_text(e.get("notes") or "", changes, fw, client_name)[0], reverse=True)
    for e in ranked:
        notes = e.get("notes") or ""
        m = re.search(r"(?s)^\s*SUMMARY\s*\n(.*?)(?:\n\s*WORK PERFORMED|\n\s*OUTCOME|\Z)", notes)
        lead = safe_sentences(m.group(1))[:2] if m else []
        body = [s for s in safe_sentences(notes[m.end():] if m else notes)
                if s not in ("WORK PERFORMED", "OUTCOME", "SUMMARY") and not re.match(r"===|(?:Call Time|From|To):", s)]
        if not m:
            lead, body = body[:2], body[2:]
        terms = change_terms(changes)
        extra = [s for s in body if _ACTION.search(s) and any(_mentions(t, s) for t in terms)
                 and not any(_mentions(t, " ".join(lead)) for t in terms)][:1]
        if lead or extra:
            return _clip(" ".join(lead + extra), 450)
    return ""


def find_tickets(changes, fw, client_name, entries, tickets):
    """Best matching tickets, strongest first. entries/tickets are the client's for this backup window."""
    groups = OrderedDict()
    for e in entries:
        if e.get("chargeToType") not in ("ServiceTicket", "ProjectTicket") or not e.get("chargeToId"):
            continue
        g = groups.setdefault(e["chargeToId"], {"entries": [], "techs": {}, "type": e["chargeToType"],
                                                "title": (e.get("ticket") or {}).get("summary") or "",
                                                "status": e.get("ticketStatus") or ""})
        g["entries"].append(e)
        name = " ".join(((e.get("member") or {}).get("name") or "").split())
        if name:
            g["techs"][name] = g["techs"].get(name, 0) + (e.get("actualHours") or 0)
    for t in tickets:       # worked on, but no time logged yet
        who = " ".join(((t.get("owner") or {}).get("name") or t.get("resources") or "").split())
        status = (t.get("status") or {}).get("name") or ""
        if t["id"] in groups or not who or status.lower().startswith("cancel"):
            continue        # no one assigned: almost always an automated alert
        groups[t["id"]] = {"entries": [], "techs": {who: 0}, "type": "ServiceTicket",
                           "title": t.get("summary") or "", "status": status}
    found = []
    for tid, g in groups.items():
        text = "\n".join([g["title"]] + [e.get("notes") or "" for e in g["entries"]])
        score, reasons = score_text(text, changes, fw, client_name)
        if score < POSSIBLE:
            continue
        found.append({"id": tid, "title": safe_title(g["title"]), "status": g["status"].strip(),
                      "techs": sorted(g["techs"], key=g["techs"].get, reverse=True),
                      "summary": summarize(g["entries"], changes, fw, client_name),
                      "match": "likely" if score >= LIKELY else "possible", "why": safe_title("; ".join(reasons)),
                      "score": score, "url": ticket_url(tid) if g["type"] == "ServiceTicket" else ""})
    found.sort(key=lambda t: (-t["score"], -t["id"]))
    if found and found[0]["match"] == "likely":     # don't bury a good match under weak ones
        found = [t for t in found if t["match"] == "likely"]
    return found[:MAX_TICKETS]


# -- used by the nightly run -------------------------------------------------------------------
class TicketFinder:
    """Looks up tickets for one run. Companies are fetched once; one client failing doesn't affect the rest."""

    def __init__(self, company_map="", client=None):
        self.client = client or ConnectWiseClient()
        self.overrides = parse_company_map(company_map)
        self._companies = None
        self._work = {}
        self.unmatched, self.errors = set(), []

    def _company(self, client_name):
        if isinstance(self._companies, ConnectWiseError):
            raise self._companies
        if self._companies is None:
            try:
                self._companies = self.client.companies()
            except ConnectWiseError as e:
                self._companies = e
                raise
        return match_company(client_name, self._companies, self.overrides)

    def lookup(self, fw, changes, since, until):
        """{"status": found | none | no_company | error, "tickets": [...]}"""
        name = fw.get("tenant_name") or ""
        try:
            company = self._company(name)
            if not company:
                self.unmatched.add(name or "(unknown client)")
                return {"status": "no_company", "tickets": []}
            start = datetime.fromisoformat(since) - WINDOW_MARGIN
            end = datetime.fromisoformat(until)
            key = (company["id"], start, end)
            if key not in self._work:
                self._work[key] = (self.client.time_entries(*key), self.client.tickets(*key))
            tickets = find_tickets(changes, fw, name, *self._work[key])
            return {"status": "found" if tickets else "none", "tickets": tickets}
        except Exception as e:      # a ticket lookup must never stop the report
            msg = str(e) if isinstance(e, ConnectWiseError) else f"Ticket lookup failed: {e.__class__.__name__}"
            if not isinstance(e, ConnectWiseError):
                log.exception("ConnectWise lookup failed for %s", name)
            if msg not in self.errors:
                self.errors.append(msg)
            return {"status": "error", "tickets": []}

    def notes(self):
        out = [f"ConnectWise: {e}" for e in self.errors]
        if self.unmatched:
            out.append("ConnectWise: no company matched " + ", ".join(sorted(self.unmatched))
                       + " (link them in Settings)")
        return out
