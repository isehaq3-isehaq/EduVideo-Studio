"""
حارس — محرك التطور الذاتي.

دورة التطور (تعمل تلقائياً كل HARIS_EVOLVE_HOURS، أو يدوياً: python -m haris evolve):
  1. تحديث استخبارات التهديدات من المصادر العالمية (عند توفر الإنترنت).
  2. الفريق الأحمر يهاجم الدفاعات الحالية بآلاف الأشكال المموّهة (بما فيها الهجمات الحقيقية المصدودة).
  3. لكل تهرّب ناجح: يجرّب تفعيل «مُطبِّع» جديد يفك أسلوب التمويه.
  4. ما تبقى: يولّد قاعدة جديدة من تسلسل الكلمات الهجومية في الحمولة.
  5. يتعلّم من حركة المرور الحقيقية: الطلبات «شبه المشبوهة» المتكررة من عناوين مختلفة تتحول إلى قواعد.
  6. كل تعديل يُختبر أولاً على مكتبة مدخلات سليمة (ثابتة + عيّنات حقيقية من تطبيقك)؛
     أي تعديل يحجب مدخلاً سليماً واحداً يُرفض ولا يُفعَّل.
  7. يعيد الهجوم لقياس التحسن، ويحفظ النتيجة وتقريراً عربياً، والجدار يحمّلها فوراً دون إعادة تشغيل.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from collections import defaultdict
from pathlib import Path

from . import redteam
from .experts import SQL_FUNCS, SQL_KEYWORDS
from .signatures import CATEGORY_AR, OPTIONAL_NORMALIZERS, RuleEngine

THRESHOLD = 5

# مدخلات سليمة متنوعة يجب ألا تُحجب أبداً (تُضاف إليها عيّنات حقيقية من حقول تطبيقك)
BENIGN_CORPUS = [
    "شاي سرنديب مركز", "حليب الكرك المغلي 5 لتر", "تم صرف الكمية للبار - ملاحظة: كرتون تالف", "سكر أبيض (كيس 10 كجم)",
    "هيل حب مطحون", "زعفران إيراني درجة أولى", "أكواب ورقية 8 أونصة", "نقدي", "تحويل بنكي", "بطاقة مدى",
    "الحروف الهجائية للأطفال", "قصة الأرنب والسلحفاة: من يفوز؟", "لماذا ننام؟ وما فائدة النوم", "جدول الضرب 7 × 8 = 56",
    "Why do we need sleep?", "Select the best answer from the list below", "Tom & Jerry", "O'Reilly", "Ahmed's order",
    "It's 5 o'clock", "price is 5 - 3 = 2", "50% off -- today only!", "Union of Arab States history", "drop-off at 5pm",
    "Q&A session: what is 2+2?", "email: user@example.com", "https://example.com/page?a=1&b=2", "background_01.png",
    "C:\\Users\\Public\\Pictures", "path/to/file.txt", "Robert'); -- just a quote in a name", "I said \"hello\" to him",
    "Call me at +966 55 123 4567", "#1 best seller", "rock & roll; jazz | blues", "a < b and b > c", "x = y * 2",
    "The script was written by students", "Fun with JavaScript for kids", "Learn about the human body",
    "ملاحظة: المورد طلب الدفع (نصف المبلغ) مقدماً", "فاتورة رقم 12345 بتاريخ 2026-12-01", "كوب 12oz; غطاء أسود",
    "علبة شاي & سكر", "ماء 330 مل * 24", "ice cream (vanilla) - large", "select a color: red, blue", "order by date please",
    "admin panel review meeting", "Learn: cat, dog, bird", "id card copy", "curl your hair", "sleep well tonight",
]

STRONG_VOCAB = {
    # SQL
    "union", "select", "sleep", "benchmark", "pg_sleep", "waitfor", "delay", "extractvalue", "updatexml", "load_file",
    "outfile", "information_schema", "xp_cmdshell", "concat", "version", "database", "drop", "insert", "exec", "declare",
    # XSS / JS
    "script", "onerror", "onload", "onfocus", "ontoggle", "onmouseover", "onclick", "alert", "prompt", "confirm",
    "javascript", "vbscript", "document", "cookie", "eval", "iframe", "svg", "fetch", "fromcharcode", "atob", "srcdoc",
    # shell
    "bash", "whoami", "passwd", "shadow", "etc", "bin", "wget", "curl", "nc", "ncat", "netcat", "chmod", "ifs", "dev", "tcp",
    "powershell", "mkfifo", "base64",
    # SSRF / SSTI / misc
    "metadata", "computemetadata", "jndi", "ldap", "rmi", "subclasses", "globals", "builtins", "mro", "class", "runtime",
    "getruntime", "proc", "environ", "filter", "resource", "gopher", "win", "ini", "env",
}
VOCAB = STRONG_VOCAB | SQL_KEYWORDS | SQL_FUNCS | {"or", "and", "from", "where", "table", "users", "password", "id", "cat",
                                                    "sh", "img", "src", "body", "input", "details", "open", "href", "http", "file"}


def _stable_id(prefix: str, pattern: str) -> str:
    return f"{prefix}-{hashlib.sha1(pattern.encode()).hexdigest()[:8]}"


def candidate_pattern(normalized: str) -> tuple[str, list[str]] | None:
    """يبني تعبيراً من أطول تسلسل متصل (2-4) من الكلمات الهجومية، على أن يحوي كلمتين قويتين على الأقل."""
    tokens = re.findall(r"[a-z_][a-z0-9_]*", normalized.lower())
    best: list[str] = []
    run: list[str] = []
    for t in tokens + ["\0"]:
        if t in VOCAB:
            run.append(t)
            continue
        for i in range(len(run)):
            for j in range(min(len(run), i + 4), i + 1, -1):
                win = run[i:j]
                if sum(w in STRONG_VOCAB for w in win) >= 2 and len(set(win)) >= 2 and len(win) > len(best):
                    best = win
        run = []
    if not best:
        return None
    pattern = r"[\W_]{0,12}".join(rf"\b{re.escape(t)}\b" for t in best)
    return pattern, best


class _Scorer:
    """يقيّم القيم بمجلس الخبراء مع مُطبِّعات/قواعد افتراضية دون تعديل الملف."""

    def __init__(self, data_dir: Path, engine: RuleEngine):
        from .waf import Council
        self.engine = engine
        self.council = Council(data_dir, engine)

    def score(self, value: str, normalizers=None, extra_rules=None) -> int:
        saved_norm, saved_rules = self.engine.normalizer_names, self.engine.rules
        try:
            if normalizers is not None:
                self.engine.normalizer_names = normalizers
            if extra_rules:
                self.engine.rules = list(saved_rules) + extra_rules
            return self.council.value_score(value)
        finally:
            self.engine.normalizer_names, self.engine.rules = saved_norm, saved_rules


def _load(path: Path) -> dict:
    if path.exists():
        try:
            return json.loads(path.read_text("utf-8"))
        except ValueError:
            pass
    return {"version": 0, "normalizers": [], "rules": [], "rejected": [], "history": []}


def evolve(data_dir: str | Path, online: bool = False, project_dir: str | Path | None = None,
           sample: int | None = None, write_report: bool = True) -> dict:
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    learned_path = data_dir / "learned_rules.json"
    learned = _load(learned_path)
    engine = RuleEngine(learned_path)
    scorer = _Scorer(data_dir, engine)
    started = time.strftime("%Y-%m-%d %H:%M:%S")
    report = {"time": started, "intel": None, "osv": None, "new_normalizers": [], "new_rules": [],
              "proposed_rules": [], "rejected": [], "unresolved": []}

    # ---- 1. استخبارات التهديدات وسلسلة الإمداد ----
    if online:
        from .intel import osv_check, update_intel
        try:
            report["intel"] = update_intel(data_dir)
        except Exception as e:
            report["intel"] = {"error": repr(e)[:200]}
        if project_dir:
            try:
                report["osv"] = osv_check(project_dir)
            except Exception as e:
                report["osv"] = {"error": repr(e)[:200]}

    # ---- مكتبة المدخلات السليمة (ثابتة + حقيقية) ----
    benign = list(dict.fromkeys(BENIGN_CORPUS + scorer.council.anomaly.benign_samples()))
    base_flagged = {b for b in benign if scorer.score(b) >= THRESHOLD}

    def false_positives(normalizers=None, extra_rules=None) -> list[str]:
        return [b for b in benign if b not in base_flagged and scorer.score(b, normalizers, extra_rules) >= THRESHOLD]

    # ---- 2. هجوم الفريق الأحمر ----
    before = redteam.run(lambda v: scorer.score(v), THRESHOLD, data_dir, sample=sample)
    report["before"] = {k: before[k] for k in ("total", "bypassed", "detection_rate")}
    remaining = list(before["bypasses"])

    # ---- 3. تفعيل مُطبِّعات جديدة (بحث جشع) ----
    norms = list(engine.normalizer_names)
    while remaining:
        best = None
        for n in OPTIONAL_NORMALIZERS:
            if n in norms:
                continue
            trial = norms + [n]
            fixed = [b for b in remaining if scorer.score(b.payload, trial) >= THRESHOLD]
            if not fixed:
                continue
            fps = false_positives(trial)
            if fps:
                report["rejected"].append({"type": "normalizer", "name": n, "reason": "يحجب مدخلات سليمة", "examples": fps[:3]})
                continue
            if best is None or len(fixed) > len(best[1]):
                best = (n, fixed)
        if not best:
            break
        norms.append(best[0])
        report["new_normalizers"].append({"name": best[0], "fixed": len(best[1])})
        remaining = [b for b in remaining if b not in best[1]]
    engine.normalizer_names = norms

    # ---- 4. توليد قواعد من التهرّبات المتبقية ----
    existing = {r["pattern"] for r in learned["rules"]}
    rejected_patterns = {r.get("pattern") for r in learned.get("rejected", [])}
    candidates: dict[str, dict] = {}
    for b in remaining:
        c = candidate_pattern(engine.normalize(b.payload))
        if not c:
            report["unresolved"].append({"category": b.category, "mutator": b.mutator, "payload": b.payload[:120]})
            continue
        pat, toks = c
        candidates.setdefault(pat, {"tokens": toks, "category": b.category, "examples": []})["examples"].append(b)

    new_rules = []
    for pat, info in candidates.items():
        if pat in existing or pat in rejected_patterns:
            continue
        rx = re.compile(pat, re.I | re.S)
        bad = [x for x in benign if rx.search(x) or rx.search(engine.normalize(x))]
        if bad:
            report["rejected"].append({"type": "rule", "pattern": pat, "reason": "يطابق مدخلات سليمة", "examples": bad[:3]})
            learned.setdefault("rejected", []).append({"pattern": pat, "reason": "false_positive", "time": started})
            for b in info["examples"]:
                report["unresolved"].append({"category": b.category, "mutator": b.mutator, "payload": b.payload[:120]})
            continue
        rule = {"id": _stable_id("LRN", pat), "category": info["category"], "expert": "red_team", "status": "active",
                "desc": "قاعدة متعلَّمة ذاتياً: " + " ← ".join(info["tokens"]), "pattern": pat, "weight": 6,
                "source": "red_team", "created": started, "covers": len(info["examples"]),
                "example": info["examples"][0].payload[:160]}
        new_rules.append(rule)
    if new_rules:
        fps = false_positives(norms, [(r, re.compile(r["pattern"], re.I | re.S)) for r in new_rules])
        if fps:   # أمان إضافي: لو أحدثت القواعد مجتمعةً إنذاراً خاطئاً تُرفض كلها
            report["rejected"].append({"type": "rule_batch", "reason": "إنذارات خاطئة مجتمعة", "examples": fps[:3]})
            new_rules = []
    report["new_rules"] = new_rules

    # ---- 5. التعلّم من حركة المرور الحقيقية ----
    events_file = data_dir / "haris_events.jsonl"
    traffic: dict[str, dict] = defaultdict(lambda: {"ips": set(), "examples": [], "category": ""})
    if events_file.exists():
        for line in events_file.read_text("utf-8").splitlines()[-20000:]:
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if e.get("action") not in ("suspicious", "monitored") or not e.get("sample"):
                continue
            c = candidate_pattern(engine.normalize(e["sample"]))
            if c:
                t = traffic[c[0]]
                t["ips"].add(e.get("ip", ""))
                t["examples"].append(e["sample"][:160])
                t["category"] = e.get("category", "suspicious")
                t["tokens"] = c[1]
    all_new = {r["pattern"] for r in new_rules} | existing
    for pat, t in traffic.items():
        if pat in all_new or pat in rejected_patterns:
            continue
        rx = re.compile(pat, re.I | re.S)
        if any(rx.search(x) or rx.search(engine.normalize(x)) for x in benign):
            continue
        rule = {"id": _stable_id("TRF", pat), "category": t["category"], "expert": "red_team",
                "desc": "قاعدة من حركة المرور: " + " ← ".join(t["tokens"]), "pattern": pat, "weight": 6,
                "source": "traffic", "created": started, "distinct_ips": len(t["ips"]), "example": t["examples"][0]}
        if len(t["ips"]) >= 3:
            rule["status"] = "active"
            report["new_rules"].append(rule)
        else:
            rule["status"] = "proposed"   # تنتظر موافقتك: python -m haris rules approve <ID>
            report["proposed_rules"].append(rule)

    # ---- 6. الحفظ وإعادة القياس ----
    learned["normalizers"] = [n for n in norms if n in OPTIONAL_NORMALIZERS]
    learned["rules"] = learned["rules"] + report["new_rules"] + [
        r for r in report["proposed_rules"] if r["id"] not in {x["id"] for x in learned["rules"]}]
    learned["rejected"] = learned.get("rejected", [])[-500:]
    learned["version"] = learned.get("version", 0) + 1
    learned["updated"] = started

    tmp_path = data_dir / "learned_rules.tmp"
    tmp_path.write_text(json.dumps(learned, ensure_ascii=False, indent=1), "utf-8")
    after_engine = RuleEngine(tmp_path)
    after_scorer = _Scorer(data_dir, after_engine)
    after = redteam.run(lambda v: after_scorer.score(v), THRESHOLD, data_dir, sample=sample)
    report["after"] = {k: after[k] for k in ("total", "bypassed", "detection_rate")}
    report["false_positives_after"] = [b for b in benign if b not in base_flagged and after_scorer.score(b) >= THRESHOLD]

    learned["history"] = (learned.get("history", []) + [{
        "time": started, "version": learned["version"], "detection_before": before["detection_rate"],
        "detection_after": after["detection_rate"], "new_normalizers": [n["name"] for n in report["new_normalizers"]],
        "new_rules": len(report["new_rules"]), "proposed": len(report["proposed_rules"]),
        "intel": report["intel"], "benign_corpus": len(benign)}])[-100:]
    tmp_path.write_text(json.dumps(learned, ensure_ascii=False, indent=1), "utf-8")
    os.replace(tmp_path, learned_path)
    report["version"] = learned["version"]

    if write_report:
        (data_dir / "evolution_report.md").write_text(to_markdown(report), "utf-8")
    try:
        from .persistence import push
        push(data_dir)
    except Exception:
        pass
    return report


def to_markdown(r: dict) -> str:
    out = [f"# تقرير التطور الذاتي لحارس — الإصدار {r.get('version')}", f"الوقت: {r['time']}", "",
           "## نتيجة هجوم الفريق الأحمر", "| | قبل | بعد |", "|---|---|---|",
           f"| حمولات الهجوم المجرَّبة | {r['before']['total']} | {r['after']['total']} |",
           f"| تهرّبت من الكشف | {r['before']['bypassed']} | {r['after']['bypassed']} |",
           f"| نسبة الكشف | {r['before']['detection_rate']}% | {r['after']['detection_rate']}% |", ""]
    if r["new_normalizers"]:
        out.append("## مُطبِّعات فُعّلت (أساليب تمويه صار حارس يفكها)")
        out += [f"- `{n['name']}` — سدّ {n['fixed']} تهرّباً" for n in r["new_normalizers"]]
        out.append("")
    if r["new_rules"]:
        out.append("## قواعد جديدة فُعّلت")
        out += [f"- `{x['id']}` [{CATEGORY_AR.get(x['category'], x['category'])}] {x['desc']} — مثال: `{x['example'][:80]}`"
                for x in r["new_rules"]]
        out.append("")
    if r["proposed_rules"]:
        out.append("## قواعد مقترحة تنتظر موافقتك (رُصدت من عناوين قليلة)")
        out += [f"- `{x['id']}` {x['desc']} — `python -m haris rules approve {x['id']}`" for x in r["proposed_rules"]]
        out.append("")
    if r["rejected"]:
        out.append("## تعديلات رُفضت لأنها كانت ستحجب مستخدمين شرعيين")
        out += [f"- {x['type']}: {x.get('name') or x.get('pattern', '')} — أمثلة: {x.get('examples')}" for x in r["rejected"][:20]]
        out.append("")
    if r["unresolved"]:
        out.append(f"## تهرّبات لم يستطع حلّها آلياً ({len(r['unresolved'])}) — تحتاج مراجعة بشرية")
        out += [f"- [{x['category']}] `{x['mutator']}`: `{x['payload'][:90]}`" for x in r["unresolved"][:25]]
        out.append("")
    if r.get("false_positives_after"):
        out.append(f"⚠️ إنذارات خاطئة بعد التطور: {r['false_positives_after'][:5]}")
    if r.get("intel"):
        out.append(f"## استخبارات التهديدات\n`{json.dumps(r['intel'], ensure_ascii=False)}`")
    if r.get("osv"):
        out.append("## ثغرات المكتبات (OSV.dev)")
        if isinstance(r["osv"], list):
            out += [f"- {x['package']}=={x['version']}: {', '.join(x['vulns'][:6])}" for x in r["osv"]] or ["- لا توجد ثغرات معروفة"]
        else:
            out.append(f"- {r['osv']}")
    return "\n".join(out)
