"""
حارس — محرّك القواعد.

يحمّل حزمة القواعد الأساسية (rules/core.json، مشتركة مع درع PHP) + القواعد والمُطبِّعات
التي تعلّمها النظام بنفسه (learned_rules.json في مجلد البيانات)، ويعيد التحميل تلقائياً عند تحديثها.
"""
from __future__ import annotations

import html
import json
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote_plus

RULES_DIR = Path(__file__).parent / "rules"
CORE = json.loads((RULES_DIR / "core.json").read_text("utf-8"))
SEAL_CHARS = CORE["seal_chars"]
RX_FLAGS = re.IGNORECASE | re.DOTALL

CATEGORY_AR = {
    "sqli": "حقن SQL", "nosql": "حقن NoSQL", "xss": "حقن سكربتات (XSS)", "traversal": "اجتياز المسارات",
    "cmdi": "حقن أوامر النظام", "ssrf": "تزوير الطلبات من الخادم (SSRF)", "ssti": "حقن القوالب",
    "php_obj": "حقن كائنات PHP", "xxe": "كيانات XML خارجية (XXE)", "crlf": "حقن الترويسات (CRLF)",
    "ldap": "حقن LDAP", "prompt": "حقن تعليمات الذكاء الاصطناعي", "anomaly": "سلوك شاذ",
    "protocol": "مخالفة بروتوكول HTTP", "scanner": "أداة مسح/روبوت هجومي", "brute_force": "تخمين كلمات المرور",
    "threat_intel": "عنوان معروف بالخطورة", "virtual_patch": "سدّ افتراضي", "banned": "عنوان محظور",
    "rate_limit": "تجاوز حد الطلبات", "suspicious": "مشبوه",
}


# ----------------------------------------------------------------------
# المُطبِّعات: تفك أساليب التمويه قبل الفحص. الأساسية مفعّلة دائماً،
# والاختيارية يفعّلها محرك التطور عندما يكتشف الفريق الأحمر تهرّباً تعالجه.
# ----------------------------------------------------------------------
def _n_url(s: str) -> str:
    for _ in range(3):
        prev, s = s, unquote_plus(s)
        if s == prev:
            break
    return s


def _n_html(s: str) -> str:
    for _ in range(2):
        prev, s = s, html.unescape(s)
        if s == prev:
            break
    return s


def _n_js_escapes(s: str) -> str:
    def rep(m):
        try:
            return chr(int(m.group(1) or m.group(2) or m.group(3), 16))
        except ValueError:
            return m.group(0)
    return re.sub(r"\\u\{?([0-9a-fA-F]{4,6})\}?|\\x([0-9a-fA-F]{2})|%u([0-9a-fA-F]{4})", rep, s)


def _n_sql_char(s: str) -> str:
    def rep(m):
        try:
            return "'" + "".join(chr(int(n)) for n in re.findall(r"\d+", m.group(1))) + "'"
        except (ValueError, OverflowError):
            return m.group(0)
    s = re.sub(r"\bchar\s*\(\s*(\d+(?:\s*,\s*\d+)*)\s*\)", rep, s, flags=re.I)
    return re.sub(r"\b0x([0-9a-f]{6,})\b",
                  lambda m: "'" + bytes.fromhex(m.group(1) if len(m.group(1)) % 2 == 0 else "0" + m.group(1)).decode("latin-1") + "'",
                  s, flags=re.I)


NORMALIZERS = {
    "url": _n_url,
    "html": _n_html,
    "nfkc": lambda s: unicodedata.normalize("NFKC", s),
    "sql_comments": lambda s: re.sub(r"/\*.*?\*/", " ", s, flags=re.S),
    # ---- اختيارية (تُفعّل بالتعلّم) ----
    "js_escapes": _n_js_escapes,
    "collapse_ws": lambda s: re.sub(r"[\s\x0b\x0c]+", " ", s),
    "strip_backslash": lambda s: re.sub(r"\\(?=[A-Za-z/])", "", s),
    "sql_char": _n_sql_char,
    "string_concat": lambda s: re.sub(r"(['\"])\s*(\+|\|\||\.)\s*\1", "", s),
    "shell_quotes": lambda s: re.sub(r"(?<=[A-Za-z])(''|\"\"|\\)(?=[A-Za-z])", "", s),
    "path_dots": lambda s: s.replace("....//", "../").replace("..../", "../").replace("..;/", "../"),
    "strip_controls": lambda s: re.sub(r"[\u200b-\u200f\u2060\ufeff\u00ad]", "", s),
}
OPTIONAL_NORMALIZERS = [n for n in NORMALIZERS if n not in CORE["normalizers"]]


@dataclass
class Hit:
    category: str
    description: str
    weight: int
    sample: str
    rule_id: str = ""
    expert: str = "owasp_crs"


class RuleEngine:
    def __init__(self, learned_path: str | Path | None = None):
        self.learned_path = Path(learned_path) if learned_path else None
        self._mtime = None
        self.reload()

    def reload(self) -> None:
        learned = {}
        if self.learned_path and self.learned_path.exists():
            try:
                learned = json.loads(self.learned_path.read_text("utf-8"))
                self._mtime = self.learned_path.stat().st_mtime
            except (OSError, ValueError):
                learned = {}
        self.normalizer_names = list(CORE["normalizers"]) + [
            n for n in learned.get("normalizers", []) if n in NORMALIZERS and n not in CORE["normalizers"]]
        rules = list(CORE["rules"]) + [r for r in learned.get("rules", []) if r.get("status", "active") == "active"]
        self.rules = []
        for r in rules:
            try:
                self.rules.append((r, re.compile(r["pattern"], RX_FLAGS)))
            except re.error:
                continue

    def maybe_reload(self) -> None:
        if self.learned_path and self.learned_path.exists() and self.learned_path.stat().st_mtime != self._mtime:
            self.reload()

    def normalize(self, value: str, names: list[str] | None = None) -> str:
        out = value
        for name in names or self.normalizer_names:
            out = NORMALIZERS[name](out)
        return out

    def inspect(self, value: str, normalizers: list[str] | None = None, extra_rules=None) -> list[Hit]:
        if not value:
            return []
        variants = {value, self.normalize(value, normalizers)}
        hits = []
        for r, rx in list(self.rules) + list(extra_rules or []):
            for text in variants:
                m = rx.search(text)
                if m:
                    hits.append(Hit(r["category"], r["desc"], int(r["weight"]), m.group(0)[:80], r["id"], r.get("expert", "owasp_crs")))
                    break
        return hits


DEFAULT_ENGINE = RuleEngine()


def inspect_value(value: str) -> list[Hit]:
    return DEFAULT_ENGINE.inspect(value)


def normalize(value: str) -> str:
    return DEFAULT_ENGINE.normalize(value)


def score(hits) -> int:
    return sum(h.weight for h in hits)
