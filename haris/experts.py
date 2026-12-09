"""
حارس — مجلس الخبراء العشرة.

كل خبير وحدة مستقلة مبنية على معرفة منشورة لجهة رائدة في الأمن السيبراني.
(هي ترجمة برمجية لمعارف ومنهجيات عامة، وليست أشخاصاً أو منتجات تلك الجهات.)

  1. owasp_crs     — قواعد الهجمات العامة (منهجية OWASP Core Rule Set)
  2. sql_engine    — تحليل حقن SQL بالترميز اللغوي (منهجية libinjection)
  3. xss_parser    — تحليل HTML بنيوياً لكشف XSS (منهجية DOMPurify / OWASP XSS Cheat Sheet)
  4. http_protocol — مخالفات بروتوكول HTTP وتهريب الطلبات (أبحاث PortSwigger)
  5. bot_hunter    — أدوات المسح والروبوتات الهجومية (أنماط إدارة الروبوتات لدى مزودي CDN)
  6. auth_guard    — تخمين كلمات المرور وحشو بيانات الدخول (NIST SP 800-63B / OWASP ASVS)
  7. threat_intel  — سمعة العناوين (قوائم Spamhaus DROP و FireHOL و abuse.ch)
  8. supply_chain  — ثغرات المكتبات المعروفة (قاعدة OSV.dev من Google) — في الماسح
  9. anomaly       — النموذج الإيجابي: يتعلّم شكل المدخلات الطبيعية لكل حقل ويرصد الشاذ
 10. red_team      — فريق أحمر آلي يهاجم الدفاعات ويولّد قواعد جديدة (MITRE CAPEC) — في redteam/evolve
"""
from __future__ import annotations

import bisect
import ipaddress
import json
import math
import re
import threading
import time
from collections import defaultdict, deque
from html.parser import HTMLParser
from pathlib import Path

from .signatures import CORE, Hit, RuleEngine

EXPERTS = [
    ("owasp_crs", "قواعد الهجمات العامة", "OWASP Core Rule Set"),
    ("sql_engine", "محلل حقن SQL", "libinjection (تحليل الرموز)"),
    ("xss_parser", "محلل XSS البنيوي", "DOMPurify / OWASP XSS Prevention"),
    ("http_protocol", "خبير بروتوكول HTTP", "PortSwigger Web Security Research"),
    ("bot_hunter", "صائد الروبوتات وأدوات المسح", "أنماط إدارة الروبوتات (CDN/WAF)"),
    ("auth_guard", "حارس الدخول", "NIST SP 800-63B / OWASP ASVS"),
    ("threat_intel", "استخبارات التهديدات", "Spamhaus DROP / FireHOL / abuse.ch"),
    ("supply_chain", "خبير سلسلة الإمداد", "OSV.dev (Google)"),
    ("anomaly", "خبير السلوك الشاذ", "النموذج الإيجابي للأمان (Positive Security Model)"),
    ("red_team", "الفريق الأحمر الآلي", "MITRE CAPEC / ATT&CK"),
]


# ======================================================================
# 1. OWASP CRS — حزمة القواعد
# ======================================================================
class CRSExpert:
    id = "owasp_crs"

    def __init__(self, engine: RuleEngine):
        self.engine = engine

    def analyze_value(self, value: str) -> list[Hit]:
        return self.engine.inspect(value)


# ======================================================================
# 2. محلل SQL بالترميز (على طريقة libinjection)
# ======================================================================
SQL_KEYWORDS = {"select", "insert", "update", "delete", "drop", "from", "where", "having", "group", "order", "by",
                "exec", "execute", "declare", "alter", "create", "truncate", "into", "values", "table", "limit",
                "offset", "procedure", "shutdown", "grant", "revoke", "null", "is", "not", "between", "case", "when",
                "then", "else", "end", "true", "false", "like", "rlike", "regexp", "sounds", "in", "exists"}
SQL_FUNCS = {"sleep", "benchmark", "pg_sleep", "load_file", "extractvalue", "updatexml", "concat", "concat_ws",
             "group_concat", "char", "chr", "ascii", "substring", "substr", "mid", "version", "database", "user",
             "current_user", "system_user", "if", "ifnull", "hex", "unhex", "md5", "length", "count", "randomblob",
             "convert", "cast", "waitfor", "json_extract", "xp_cmdshell"}
SQL_LOGIC = {"or", "and", "xor", "div", "mod"}
_SQL_TOKEN = re.compile(
    r"(?P<c>--[^\n]*|#[^\n]*|/\*.*?(\*/|$))|(?P<s>'(?:[^'\\]|\\.|'')*'?|\"(?:[^\"\\]|\\.)*\"?|`[^`]*`?)"
    r"|(?P<n>0x[0-9a-f]+|\d+(\.\d+)?)|(?P<w>@{0,2}[a-z_][a-z0-9_$.]*)|(?P<op>\|\||&&|<=|>=|<>|!=|[=<>+\-*/%^~!|&])"
    r"|(?P<p>[(),;])|(?P<ws>\s+)|(?P<x>.)", re.I | re.S)
# أنماط البصمات الخبيثة (s=نص، 1=رقم، k=كلمة SQL، U=union، &=منطق، o=عامل، f=دالة، c=تعليق، v=معرّف)
SQL_BAD_FINGERPRINTS = [
    (r"^s\)*&\(*[s1v]\)*o\(*[s1v]", "شرط دائم الصحة بعد إغلاق النص", 6),
    (r"^s\)*&\(*1\)*(c|;|$)|^s\)*&\(*v\)*(c|;)", "OR بعد إغلاق النص ثم تعليق", 6),
    (r"^s\)*&\(*f\(", "دالة SQL بعد إغلاق النص", 6),
    (r"^s\)*U", "UNION بعد إغلاق النص", 6),
    (r"^s\)*;k", "استعلام مكدّس بعد إغلاق النص", 6),
    (r"^s\)*(o|&)?\(*k", "كلمة SQL بعد إغلاق النص", 5),
    (r"^s\)*c$", "إغلاق النص ثم تعليق", 3),
    (r"^1\)*&\(*1o1", "شرط رقمي دائم الصحة", 5),
    (r"^1\)*U", "UNION بعد رقم", 6),
    (r"^1\)*;k", "استعلام مكدّس بعد رقم", 6),
    (r"^[1s]\)*&\(*f\(", "دالة زمنية بعد رقم", 5),
    (r"Uk", "UNION SELECT", 6),
    (r"F\(", "دالة SQL خطرة", 5),
]
SQL_DANGER_FUNCS = {"sleep", "benchmark", "pg_sleep", "load_file", "extractvalue", "updatexml", "xp_cmdshell", "randomblob"}


def sql_fingerprint(text: str) -> str:
    fp = []
    for m in _SQL_TOKEN.finditer(text):
        kind = m.lastgroup
        tok = m.group(0).lower()
        if kind == "ws" or kind == "x":
            continue
        if kind == "c":
            fp.append("c")
        elif kind == "s":
            fp.append("s")
        elif kind == "n":
            fp.append("1")
        elif kind == "w":
            if tok == "union":
                fp.append("U")
            elif tok in SQL_LOGIC:
                fp.append("&")
            elif tok in SQL_DANGER_FUNCS:
                fp.append("F")
            elif tok in SQL_FUNCS:
                fp.append("f")
            elif tok in SQL_KEYWORDS:
                fp.append("k")
            else:
                fp.append("v")
        elif kind == "op":
            fp.append("&" if tok in ("||", "&&") else "o")
        else:
            fp.append(tok)
        if len(fp) >= 12:
            break
    # f/F لا تُعدّ دالة إلا إذا تبعها قوس
    out = "".join(fp)
    return re.sub(r"[fF](?!\()", "v", out)


class SQLTokenExpert:
    id = "sql_engine"
    _compiled = [(re.compile(p), d, w) for p, d, w in SQL_BAD_FINGERPRINTS]

    def analyze_value(self, value: str, normalized: str | None = None) -> list[Hit]:
        text = normalized if normalized is not None else value
        if len(text) > 2000 or not re.search(r"['\"`\d]|\b(union|select|or|and|sleep|benchmark)\b", text, re.I):
            return []
        contexts = [("raw", text)]
        for q in ("'", '"'):
            i = text.find(q)
            if i != -1:
                contexts.append((q, "'x'" + text[i + 1:]))   # كأن القيمة داخل نص مُحاط بعلامة اقتباس
        best = None
        for ctx, t in contexts:
            fp = sql_fingerprint(t)
            for rx, desc, w in self._compiled:
                # أنماط "إغلاق النص" لا تُطبّق إلا في سياق الاقتباس المُفترض، تجنباً لإنذارات خاطئة على نص عادي
                if ctx == "raw" and rx.pattern.startswith("^s"):
                    continue
                if rx.search(fp) and (best is None or w > best.weight):
                    best = Hit("sqli", f"{desc} [بصمة {fp}]", w, value[:80], "SQLTOK", self.id)
        return [best] if best else []


# ======================================================================
# 3. محلل XSS بنيوي
# ======================================================================
DANGEROUS_TAGS = {"script", "iframe", "frame", "frameset", "object", "embed", "applet", "base", "portal"}
URL_ATTRS = {"href", "src", "action", "formaction", "data", "xlink:href", "background", "poster", "lowsrc", "dynsrc", "codebase"}


class _TagCollector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag.lower(), [(k.lower(), v or "") for k, v in attrs]))

    handle_startendtag = handle_starttag


class XSSParserExpert:
    id = "xss_parser"

    def analyze_value(self, value: str, normalized: str | None = None) -> list[Hit]:
        text = normalized if normalized is not None else value
        if "<" not in text:
            return []
        p = _TagCollector()
        try:
            p.feed(text[:5000])
            p.close()
        except Exception:
            return []
        hits = []
        for tag, attrs in p.tags:
            if tag in DANGEROUS_TAGS:
                hits.append(Hit("xss", f"وسم خطِر <{tag}>", 6, f"<{tag}", "XSSP-TAG", self.id))
            if tag == "meta" and any(k == "http-equiv" and "refresh" in v.lower() for k, v in attrs):
                hits.append(Hit("xss", "إعادة توجيه meta refresh", 5, "<meta refresh", "XSSP-META", self.id))
            for k, v in attrs:
                compact = re.sub(r"[\s\x00-\x1f]", "", v).lower()
                if k.startswith("on"):
                    hits.append(Hit("xss", f"سمة حدث {k} في <{tag}>", 6, f"<{tag} {k}=", "XSSP-EVT", self.id))
                elif k in URL_ATTRS and compact.startswith(("javascript:", "vbscript:", "data:text/html", "data:image/svg")):
                    hits.append(Hit("xss", f"رابط سكربت في {k}", 6, f"{k}={compact[:30]}", "XSSP-URL", self.id))
                elif k == "srcdoc":
                    hits.append(Hit("xss", "سمة srcdoc", 5, "srcdoc=", "XSSP-SRCDOC", self.id))
                elif k == "style" and re.search(r"expression\(|javascript:|url\(\s*['\"]?\s*javascript", compact):
                    hits.append(Hit("xss", "CSS خطِر في style", 5, "style=", "XSSP-CSS", self.id))
        return hits[:3]


# ======================================================================
# 4. بروتوكول HTTP
# ======================================================================
class ProtocolExpert:
    id = "http_protocol"
    BAD_METHODS = {"TRACE", "TRACK", "DEBUG", "CONNECT", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK"}

    def analyze_request(self, ctx) -> list[Hit]:
        h, hits = ctx["headers"], []
        if ctx["method"].upper() in self.BAD_METHODS:
            hits.append(Hit("protocol", f"طريقة HTTP غير مسموحة: {ctx['method']}", 6, ctx["method"], "PROTO-METHOD", self.id))
        if "content-length" in h and "transfer-encoding" in h:
            hits.append(Hit("protocol", "تهريب طلبات: Content-Length مع Transfer-Encoding", 6, "CL+TE", "PROTO-SMUGGLE", self.id))
        te = h.get("transfer-encoding", [])
        if te and any(v.strip().lower() != "chunked" for v in te):
            hits.append(Hit("protocol", "Transfer-Encoding مموّه", 5, te[0][:40], "PROTO-TE", self.id))
        if len(set(h.get("content-length", []))) > 1:
            hits.append(Hit("protocol", "قيم Content-Length متعارضة", 6, "CL", "PROTO-CL", self.id))
        hosts = h.get("host", [])
        if len(hosts) > 1 or any(not re.fullmatch(r"[A-Za-z0-9.\-:\[\]]{1,255}", x) for x in hosts):
            hits.append(Hit("protocol", "ترويسة Host مشبوهة", 5, (hosts or [""])[0][:40], "PROTO-HOST", self.id))
        if "x-original-url" in h or "x-rewrite-url" in h:
            hits.append(Hit("protocol", "محاولة تجاوز المسار عبر X-Original-URL", 4, "x-original-url", "PROTO-OVERRIDE", self.id))
        if len(ctx.get("raw_url", "")) > 4096:
            hits.append(Hit("protocol", "رابط طويل جداً", 4, "url>4096", "PROTO-LONG", self.id))
        if ctx.get("param_count", 0) > 300:
            hits.append(Hit("protocol", "عدد معاملات ضخم (HPP/DoS)", 4, str(ctx["param_count"]), "PROTO-PARAMS", self.id))
        return hits


# ======================================================================
# 5. صائد الروبوتات وأدوات المسح
# ======================================================================
class BotExpert:
    id = "bot_hunter"

    def __init__(self, burst_404: int = 15):
        self.ua_rx = re.compile("|".join(re.escape(u) for u in CORE["scanner_user_agents"]), re.I)
        self.probes = [p.lower() for p in CORE["probe_paths"]]
        self.burst_404 = burst_404
        self._404 = defaultdict(deque)
        self._lock = threading.Lock()

    def analyze_request(self, ctx) -> list[Hit]:
        hits = []
        ua = " ".join(ctx["headers"].get("user-agent", []))
        m = self.ua_rx.search(ua)
        if m:
            hits.append(Hit("scanner", f"أداة مسح هجومية: {m.group(0)}", 6, ua[:60], "BOT-UA", self.id))
        path = ctx["path"].lower()
        for p in self.probes:
            if p in path:
                hits.append(Hit("scanner", f"استطلاع مسار حساس {p}", 6, path[:60], "BOT-PROBE", self.id))
                break
        if not ua.strip():
            hits.append(Hit("scanner", "طلب بلا User-Agent", 1, "", "BOT-NOUA", self.id))
        return hits

    def observe_response(self, ip: str, status: int) -> bool:
        """يرجع True إذا تجاوز العنوان حد أخطاء 404 (مسح للمسارات)."""
        if status != 404:
            return False
        now = time.monotonic()
        with self._lock:
            q = self._404[ip]
            q.append(now)
            while q and now - q[0] > 60:
                q.popleft()
            return len(q) > self.burst_404


# ======================================================================
# 6. حارس الدخول
# ======================================================================
class AuthGuardExpert:
    id = "auth_guard"

    def __init__(self, login_paths=("/login", "/token", "/auth", "/signin"), max_attempts=20, max_failures=10, window=300):
        self.login_paths = tuple(login_paths)
        self.max_attempts, self.max_failures, self.window = max_attempts, max_failures, window
        self._attempts = defaultdict(deque)
        self._fails = defaultdict(deque)
        self._lock = threading.Lock()

    def _push(self, store, ip) -> int:
        now = time.monotonic()
        q = store[ip]
        q.append(now)
        while q and now - q[0] > self.window:
            q.popleft()
        return len(q)

    def analyze_request(self, ctx) -> list[Hit]:
        if ctx["method"] == "POST" and ctx["path"].rstrip("/").endswith(self.login_paths):
            with self._lock:
                n = self._push(self._attempts, ctx["ip"])
            if n > self.max_attempts:
                return [Hit("brute_force", f"{n} محاولة دخول خلال 5 دقائق", 6, ctx["path"], "AUTH-RATE", self.id)]
        return []

    def observe_response(self, ip: str, status: int) -> bool:
        """يرجع True إذا تكررت حالات الرفض 401/403 من التطبيق (حشو بيانات دخول)."""
        if status not in (401, 403):
            return False
        with self._lock:
            return self._push(self._fails, ip) > self.max_failures


# ======================================================================
# 7. استخبارات التهديدات
# ======================================================================
class ThreatIntelExpert:
    id = "threat_intel"

    def __init__(self, data_dir: str | Path):
        self.file = Path(data_dir) / "intel_ips.json"
        self._mtime = None
        self.v4, self.v6, self.meta = [], [], {}
        self.reload()

    def reload(self):
        if not self.file.exists():
            return
        try:
            data = json.loads(self.file.read_text("utf-8"))
            self._mtime = self.file.stat().st_mtime
        except (OSError, ValueError):
            return
        v4, v6 = [], []
        for cidr in data.get("networks", []):
            try:
                n = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue
            (v4 if n.version == 4 else v6).append((int(n.network_address), int(n.broadcast_address)))
        self.v4, self.v6 = sorted(v4), sorted(v6)
        self.meta = {k: v for k, v in data.items() if k != "networks"}

    def lookup(self, ip: str) -> bool:
        if self.file.exists() and self.file.stat().st_mtime != self._mtime:
            self.reload()
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if addr.is_private or addr.is_loopback or addr.is_reserved:
            return False
        ranges = self.v4 if addr.version == 4 else self.v6
        x = int(addr)
        i = bisect.bisect_right(ranges, (x, float("inf"))) - 1
        return i >= 0 and ranges[i][0] <= x <= ranges[i][1]

    def analyze_request(self, ctx) -> list[Hit]:
        if self.lookup(ctx["ip"]):
            return [Hit("threat_intel", "العنوان مدرج في قوائم التهديدات العالمية", 6, ctx["ip"], "INTEL-IP", self.id)]
        return []


# ======================================================================
# 9. خبير السلوك الشاذ (يتعلّم ذاتياً)
# ======================================================================
RISKY_CHARS = set("'\"<>;()|&$`{}\\%=*#")


def _char_classes(value: str) -> set[str]:
    cls = set()
    for ch in value[:500]:
        if "؀" <= ch <= "ۿ":
            cls.add("ar")
        elif ch.isascii() and ch.isalpha():
            cls.add("latin")
        elif ch.isdigit():
            cls.add("digit")
        elif ch.isspace():
            cls.add("space")
        elif ch in RISKY_CHARS:
            cls.add(ch)
        elif not ch.isalnum():
            cls.add("sym")
        else:
            cls.add("other")
    return cls


class AnomalyExpert:
    """يبني لكل (مسار، حقل) ملفاً للقيم الطبيعية: توزيع الطول وفئات الحروف، ويحتفظ بعيّنات سليمة
    يستخدمها محرك التطور لاختبار أي قاعدة جديدة قبل تفعيلها (حتى لا تحجب مستخدمين شرعيين)."""
    id = "anomaly"

    def __init__(self, data_dir: str | Path, learn_min: int = 100, max_samples: int = 30, keep_samples: bool = True):
        self.file = Path(data_dir) / "profiles.json"
        self.learn_min, self.max_samples, self.keep_samples = learn_min, max_samples, keep_samples
        self._lock = threading.Lock()
        self._dirty = 0
        try:
            self.profiles = json.loads(self.file.read_text("utf-8")) if self.file.exists() else {}
        except (OSError, ValueError):
            self.profiles = {}

    def analyze_field(self, route: str, param: str, value: str) -> list[Hit]:
        p = self.profiles.get(f"{route}|{param}")
        if not p or p["n"] < self.learn_min:
            return []
        hits = []
        new_risky = [c for c in _char_classes(value) if c in RISKY_CHARS and c not in p["classes"]]
        if new_risky:
            w = 2 if len(new_risky) < 3 else 3
            hits.append(Hit("anomaly", f"حروف لم تظهر أبداً في هذا الحقل: {''.join(sorted(new_risky))}", w,
                            value[:80], "ANOM-CHARS", self.id))
        std = math.sqrt(p["m2"] / max(p["n"] - 1, 1))
        if len(value) > max(3 * p["max_len"], 64) and std > 0 and (len(value) - p["mean"]) / std > 6:
            hits.append(Hit("anomaly", f"طول غير معتاد ({len(value)} مقابل متوسط {p['mean']:.0f})", 2,
                            value[:40], "ANOM-LEN", self.id))
        return hits

    def learn(self, route: str, items) -> None:
        with self._lock:
            for loc, param, value in items:
                if loc not in ("query", "body") or param.endswith("#key") or param == "__raw__":
                    continue
                key = f"{route}|{param}"
                if key not in self.profiles and len(self.profiles) >= 3000:
                    continue
                p = self.profiles.setdefault(key, {"n": 0, "mean": 0.0, "m2": 0.0, "max_len": 0, "classes": {}, "samples": []})
                n = p["n"] = p["n"] + 1
                L = len(value)
                d = L - p["mean"]
                p["mean"] += d / n
                p["m2"] += d * (L - p["mean"])
                p["max_len"] = max(p["max_len"], L)
                for c in _char_classes(value):
                    p["classes"][c] = p["classes"].get(c, 0) + 1
                if self.keep_samples and 0 < L <= 200 and len(p["samples"]) < self.max_samples and value not in p["samples"]:
                    p["samples"].append(value)
            self._dirty += 1
            if self._dirty >= 25:
                self.save_locked()

    def save_locked(self):
        tmp = self.file.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.profiles, ensure_ascii=False), "utf-8")
        tmp.replace(self.file)
        self._dirty = 0

    def save(self):
        with self._lock:
            self.save_locked()

    def benign_samples(self) -> list[str]:
        return [s for p in self.profiles.values() for s in p.get("samples", [])]
