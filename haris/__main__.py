"""
واجهة سطر الأوامر لحارس.

  python -m haris scan <مسار>  [--json] [-o report.md] [--fail-on high]
  python -m haris status       [--data-dir DIR] [-n 20]
  python -m haris unban <IP>   [--data-dir DIR]
  python -m haris unpatch <ID> [--data-dir DIR]
  python -m haris experts                      مجلس الخبراء العشرة
  python -m haris redteam      [--data-dir DIR] هجوم الفريق الأحمر على الدفاعات الحالية
  python -m haris evolve       [--data-dir DIR] [--online] [--project .]   دورة تطور ذاتي
  python -m haris intel update [--data-dir DIR] تحديث قوائم العناوين الخطرة
  python -m haris rules list|approve <ID>|reject <ID> [--data-dir DIR]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .scanner import SEVERITY_ORDER, scan_path, to_json, to_markdown
from .signatures import CATEGORY_AR
from .waf import HarisState


def _state(args) -> HarisState:
    return HarisState(args.data_dir or os.getenv("HARIS_DATA_DIR", "/tmp/haris"))


def cmd_scan(args) -> int:
    findings = scan_path(args.path)
    if args.online:
        from .intel import osv_check
        from .scanner import Finding
        try:
            for v in osv_check(args.path):
                findings.insert(0, Finding("DEP002", "high", f"مكتبة بها ثغرات معروفة: {v['package']}=={v['version']}",
                                           "requirements/composer", 0, ", ".join(v["vulns"][:8]),
                                           "حدّث المكتبة إلى إصدار مُصلَح (راجع osv.dev لكل معرّف)."))
        except Exception as e:
            print(f"تعذّر الاتصال بـ OSV.dev: {e}", file=sys.stderr)
    text = to_json(findings) if args.json else to_markdown(findings, args.path)
    if args.output:
        Path(args.output).write_text(text, "utf-8")
        print(f"تم حفظ التقرير في {args.output} — {len(findings)} ملاحظة.")
    else:
        print(text)
    limit = SEVERITY_ORDER.get(args.fail_on)
    if limit is not None and any(SEVERITY_ORDER[f.severity] <= limit for f in findings):
        return 2
    return 0


def cmd_status(args) -> int:
    st = _state(args)
    d = st.data
    print(f"🛡️  حارس — مجلد البيانات: {st.dir}\n")
    print(f"العناوين المحظورة ({len(d['bans'])}):")
    for ip, until in d["bans"].items():
        print(f"  - {ip}  {'دائم' if until == 0 else 'حتى ' + __import__('time').strftime('%Y-%m-%d %H:%M', __import__('time').localtime(until))}")
    print(f"\nالسدود الافتراضية ({len(d['patches'])}):")
    for p in d["patches"]:
        print(f"  - [{p['id']}] {p['route']} ← الحقل '{p['param']}' ← {CATEGORY_AR.get(p['category'], p['category'])}"
              f"  (حروف مُسدّة: {p['sealed_chars']!r}, أُنشئ {p['created']})")
    print(f"\nآخر الحوادث:")
    if st.events_file.exists():
        lines = st.events_file.read_text("utf-8").splitlines()[-args.n:]
        for line in lines:
            e = json.loads(line)
            print(f"  {e['time']}  {e['ip']:<15} {e.get('method', ''):<6} {e['route']}  "
                  f"{CATEGORY_AR.get(e['category'], e['category'])}  [{e['action']}]"
                  + (f"  حقل={e['param']}" if e.get("param") else "")
                  + ("  ⛔ حُظر" if e.get("ip_banned") else "")
                  + (f"  🧱 سد جديد {e['new_patch']}" if e.get("new_patch") else ""))
    else:
        print("  لا توجد حوادث مسجلة.")
    return 0


def cmd_experts(args) -> int:
    from .experts import EXPERTS
    print("🛡️  مجلس خبراء حارس (كل خبير مبني على المعرفة المنشورة للجهة المذكورة):\n")
    for i, (eid, name, src) in enumerate(EXPERTS, 1):
        print(f"  {i:>2}. {name:<30} [{eid}]  ← {src}")
    return 0


def cmd_redteam(args) -> int:
    from . import redteam
    from .signatures import RuleEngine
    from .waf import Council
    d = Path(args.data_dir or os.getenv("HARIS_DATA_DIR", "/tmp/haris"))
    d.mkdir(parents=True, exist_ok=True)
    council = Council(d, RuleEngine(d / "learned_rules.json"))
    r = redteam.run(council.value_score, 5, d)
    print(f"🔴 الفريق الأحمر: {r['total']} حمولة مموّهة — تهرّب منها {r['bypassed']} — نسبة الكشف {r['detection_rate']}%\n")
    for cat, (tot, byp) in sorted(r["per_category"].items()):
        print(f"  {CATEGORY_AR.get(cat, cat):<28} {tot - byp}/{tot}")
    for b in r["bypasses"][:args.n]:
        print(f"  ⚠️  [{b.category}] {b.mutator}: {b.payload[:90]!r}")
    return 0 if not r["bypassed"] else 1


def cmd_evolve(args) -> int:
    from .evolve import evolve
    d = args.data_dir or os.getenv("HARIS_DATA_DIR", "/tmp/haris")
    r = evolve(d, online=args.online, project_dir=args.project)
    print(f"🧬 دورة التطور اكتملت (الإصدار {r['version']})")
    print(f"   نسبة الكشف: {r['before']['detection_rate']}% ← {r['after']['detection_rate']}%")
    print(f"   مُطبِّعات جديدة: {[n['name'] for n in r['new_normalizers']] or 'لا يوجد'}")
    print(f"   قواعد جديدة مفعّلة: {len(r['new_rules'])} — مقترحة للمراجعة: {len(r['proposed_rules'])}")
    print(f"   تعديلات رُفضت لحماية المستخدمين الشرعيين: {len(r['rejected'])}")
    print(f"   التقرير الكامل: {Path(d) / 'evolution_report.md'}")
    return 0


def cmd_intel(args) -> int:
    from .intel import update_intel
    r = update_intel(args.data_dir or os.getenv("HARIS_DATA_DIR", "/tmp/haris"))
    print(json.dumps(r, ensure_ascii=False, indent=2))
    return 0 if r.get("updated") or r.get("kept_previous") else 1


def cmd_rules(args) -> int:
    path = Path(args.data_dir or os.getenv("HARIS_DATA_DIR", "/tmp/haris")) / "learned_rules.json"
    data = json.loads(path.read_text("utf-8")) if path.exists() else {"rules": [], "normalizers": []}
    if args.action == "list":
        print(f"مُطبِّعات متعلَّمة: {data.get('normalizers')}")
        for r in data["rules"]:
            print(f"  [{r.get('status', 'active'):<8}] {r['id']}  {r['desc']}  (مصدر: {r.get('source')})")
        return 0
    found = False
    for r in data["rules"]:
        if r["id"] == args.id:
            r["status"] = "active" if args.action == "approve" else "rejected"
            found = True
    if found:
        path.write_text(json.dumps(data, ensure_ascii=False, indent=1), "utf-8")
    print("تم." if found else "لا توجد قاعدة بهذا المعرّف.")
    return 0 if found else 1


def cmd_unban(args) -> int:
    print("تم فك الحظر." if _state(args).unban(args.ip) else "العنوان غير محظور.")
    return 0


def cmd_unpatch(args) -> int:
    print("تمت إزالة السد." if _state(args).remove_patch(args.id) else "لا يوجد سد بهذا المعرّف.")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="haris", description="حارس — كشف الثغرات وصدّ الاختراقات")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="فحص الكود المصدري بحثاً عن ثغرات")
    s.add_argument("path")
    s.add_argument("--json", action="store_true", help="إخراج JSON بدل Markdown")
    s.add_argument("-o", "--output")
    s.add_argument("--fail-on", choices=list(SEVERITY_ORDER), help="رمز خروج 2 عند وجود ثغرة بهذه الخطورة أو أعلى (لـ CI)")
    s.set_defaults(func=cmd_scan)

    s.add_argument("--online", action="store_true", help="فحص ثغرات المكتبات عبر OSV.dev")

    for name, fn, extra in (("status", cmd_status, None), ("unban", cmd_unban, "ip"), ("unpatch", cmd_unpatch, "id"),
                            ("experts", cmd_experts, None), ("redteam", cmd_redteam, None), ("evolve", cmd_evolve, None)):
        p = sub.add_parser(name)
        if extra:
            p.add_argument(extra)
        p.add_argument("--data-dir")
        if name in ("status", "redteam"):
            p.add_argument("-n", type=int, default=20)
        if name == "evolve":
            p.add_argument("--online", action="store_true", help="تحديث الاستخبارات وفحص المكتبات من الإنترنت")
            p.add_argument("--project", help="مجلد المشروع لفحص ثغرات المكتبات")
        p.set_defaults(func=fn)

    p = sub.add_parser("intel")
    p.add_argument("action", choices=["update"])
    p.add_argument("--data-dir")
    p.set_defaults(func=cmd_intel)

    p = sub.add_parser("rules")
    p.add_argument("action", choices=["list", "approve", "reject"])
    p.add_argument("id", nargs="?")
    p.add_argument("--data-dir")
    p.set_defaults(func=cmd_rules)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
