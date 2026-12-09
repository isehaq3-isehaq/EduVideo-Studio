"""
حارس — توقيعات كشف محاولات الاختراق.

كل توقيع ينتمي إلى فئة (sqli / xss / traversal / cmdi / ssrf / ...) وله وزن.
تُفك ترميزات المدخلات (URL / HTML / unicode) قبل الفحص حتى لا يتهرّب المهاجم بالترميز.
"""
from __future__ import annotations

import html
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote_plus

# (الفئة، الوصف، النمط، الوزن). الطلب يُحجب إذا بلغ مجموع الأوزان العتبة (افتراضياً 5).
_RAW_SIGNATURES = [
    # ---- حقن SQL ----
    ("sqli", "UNION SELECT", r"\bunion\b[\s/*()]+(all[\s/*()]+)?select\b", 6),
    ("sqli", "شرط دائم الصحة (OR 1=1)", r"['\"`)]\s*(or|and|\|\||&&)\s*['\"`(]?\s*\w+\s*['\"`)]?\s*(=|like|<|>)\s*['\"`(]?\s*\w+", 6),
    ("sqli", "تعليق بعد علامة اقتباس", r"['\"`]\s*\)?\s*(--|#|/\*)", 4),
    ("sqli", "استعلام مُكدّس", r";\s*(drop|delete|insert|update|alter|create|truncate|exec)\b", 6),
    ("sqli", "حقن زمني/أعمى", r"\b(sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\(?", 5),
    ("sqli", "استطلاع قاعدة البيانات", r"\b(information_schema|sysobjects|pg_catalog|mysql\.user|sqlite_master)\b", 5),
    ("sqli", "دوال قراءة ملفات SQL", r"\b(load_file|into\s+(out|dump)file)\b", 6),
    # ---- XSS ----
    ("xss", "وسم script", r"<\s*/?\s*script\b", 6),
    ("xss", "بروتوكول javascript:", r"\b(javascript|vbscript)\s*:", 5),
    ("xss", "معالج حدث HTML", r"<[^>]*\bon[a-z]{3,}\s*=", 6),
    ("xss", "وسوم خطرة", r"<\s*(iframe|object|embed|svg|math|base|meta|link|form)\b", 4),
    ("xss", "data:text/html", r"data\s*:\s*text/html", 5),
    ("xss", "تعبيرات JS خطرة", r"\b(document\.cookie|document\.domain|window\.location|eval\s*\(|alert\s*\(|prompt\s*\(|String\.fromCharCode)", 4),
    # ---- اجتياز المسارات ----
    ("traversal", "../ اجتياز مجلدات", r"(\.\.[/\\])|([/\\]\.\.$)|(^\.\.$)", 6),
    ("traversal", "ملفات نظام حساسة", r"(/etc/(passwd|shadow|hosts)|/proc/self|c:\\windows|boot\.ini|\.ssh/|\.env\b|wp-config\.php|\.git/)", 6),
    ("traversal", "بايت فارغ", r"\x00", 6),
    ("traversal", "غلاف PHP خطِر", r"\b(php|file|phar|zip|expect|glob)://", 6),
    # ---- حقن أوامر النظام ----
    ("cmdi", "فاصل أوامر يتبعه أمر نظام", r"(;|\||&&)\s*(cat|ls|id|whoami|uname|wget|curl|bash|sh|nc|ncat|python\d?|perl|php|ruby|powershell|cmd|rm|chmod|chown|ping|nslookup)\b", 6),
    ("cmdi", "استبدال أوامر $( )", r"\$\([^)]*\)", 5),
    ("cmdi", "استبدال أوامر بعلامة ``", r"`[^`]+`", 4),
    ("cmdi", "إعادة توجيه shell", r"(/dev/tcp/|>\s*/dev/null|2>&1)", 5),
    # ---- SSRF ----
    ("ssrf", "خادم بيانات السحابة الوصفية", r"(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|fd00:ec2::254)", 6),
    ("ssrf", "عنوان محلي داخلي", r"\b(https?|gopher|dict|ftp)://(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1?\]|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)", 5),
    # ---- حقن القوالب / التعابير ----
    ("ssti", "حقن قوالب", r"(\{\{.*(__class__|__globals__|config|self|request).*\}\}|\$\{.*(jndi|java|runtime).*\})", 6),
    ("ssti", "Log4Shell / JNDI", r"\$\{\s*jndi\s*:", 6),
    # ---- حقن تعليمات الذكاء الاصطناعي ----
    ("prompt", "محاولة تجاوز تعليمات النموذج", r"(ignore|disregard|forget)\s+(all\s+|the\s+)?(previous|above|prior|system)\s+(instructions|prompt|rules)|تجاهل\s+(كل\s+|جميع\s+)?(التعليمات|الأوامر)\s+(السابقة|أعلاه)", 5),
]

SIGNATURES = [(c, d, re.compile(p, re.IGNORECASE | re.DOTALL), w) for c, d, p, w in _RAW_SIGNATURES]

# حروف "مُسدّة" لكل فئة: تُستخدم في الترقيع الافتراضي (virtual patch).
# بعد رصد هجوم من فئة معينة على حقل معين، يُمنع ظهور هذه الحروف في ذلك الحقل نهائياً.
SEAL_CHARS = {
    "sqli": "'\";`\\",
    "xss": "<>\"'`",
    "traversal": "/\\\x00",
    "cmdi": ";|&`$<>\n",
    "ssrf": ":/@",
    "ssti": "{}$%",
    "prompt": "",
}

CATEGORY_AR = {
    "sqli": "حقن SQL",
    "xss": "حقن سكربتات (XSS)",
    "traversal": "اجتياز المسارات",
    "cmdi": "حقن أوامر النظام",
    "ssrf": "تزوير الطلبات من الخادم (SSRF)",
    "ssti": "حقن القوالب",
    "prompt": "حقن تعليمات الذكاء الاصطناعي",
    "virtual_patch": "سدّ افتراضي",
    "banned": "عنوان محظور",
    "rate_limit": "تجاوز حد الطلبات",
}


@dataclass
class Hit:
    category: str
    description: str
    weight: int
    sample: str


def normalize(value: str, rounds: int = 3) -> str:
    """فك الترميز المتعدد (URL مزدوج، كيانات HTML، أشكال يونيكود) لكشف التهرّب."""
    out = value
    for _ in range(rounds):
        prev = out
        out = unquote_plus(out)
        out = html.unescape(out)
        if out == prev:
            break
    out = unicodedata.normalize("NFKC", out)
    # إزالة تعليقات SQL المُضمّنة التي تُستخدم لتقطيع الكلمات: UN/**/ION
    out = re.sub(r"/\*.*?\*/", " ", out)
    return out


def inspect_value(value: str) -> list[Hit]:
    if not value:
        return []
    text = normalize(value)
    hits = []
    for cat, desc, rx, weight in SIGNATURES:
        m = rx.search(text)
        if m:
            hits.append(Hit(cat, desc, weight, m.group(0)[:80]))
    return hits


def score(hits: list[Hit]) -> int:
    return sum(h.weight for h in hits)
