"""اختبارات مجلس الخبراء العشرة ومحرك التطور الذاتي."""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from haris import EXPERTS, HarisGuard  # noqa: E402
from haris import intel, redteam  # noqa: E402
from haris.evolve import BENIGN_CORPUS, candidate_pattern, evolve  # noqa: E402
from haris.experts import AnomalyExpert, SQLTokenExpert, ThreatIntelExpert, XSSParserExpert, sql_fingerprint  # noqa: E402
from haris.signatures import RuleEngine  # noqa: E402
from haris.waf import Council  # noqa: E402


def test_ten_experts():
    assert len(EXPERTS) == 10 and len({e[0] for e in EXPERTS}) == 10


# ---------------- 2. محلل SQL ----------------
@pytest.mark.parametrize("payload", ["1' OR '1'='1", "admin' OR 1=1#", "') or ('x'='x", "1 UNION SELECT 1,2",
                                     "1' AND SLEEP(5)-- ", "x'; DROP TABLE users", "1 or 1=1"])
def test_sql_token_expert_detects(payload):
    assert sum(h.weight for h in SQLTokenExpert().analyze_value(payload)) >= 5, sql_fingerprint(payload)


@pytest.mark.parametrize("text", ["O'Reilly", "Ahmed's order from Riyadh", "'Hello' from Ahmed", "It's 5 o'clock",
                                  "price 5 = 5", "Tom & Jerry", "select a color"])
def test_sql_token_expert_benign(text):
    assert sum(h.weight for h in SQLTokenExpert().analyze_value(text)) < 5


# ---------------- 3. محلل XSS ----------------
@pytest.mark.parametrize("payload", ["<img src=x onerror=alert(1)>", "<a href=' java\tscript:alert(1)'>x</a>",
                                     "<iframe srcdoc='x'>", "<details open ontoggle=f()>", "<script>x</script>"])
def test_xss_parser(payload):
    assert sum(h.weight for h in XSSParserExpert().analyze_value(payload)) >= 5


def test_xss_parser_benign():
    assert XSSParserExpert().analyze_value("a < b and b > c") == []
    assert XSSParserExpert().analyze_value("<b>bold</b> text") == []


# ---------------- WAF مع خبراء الطلب ----------------
def make_app(tmp_path, **kw):
    app = FastAPI()

    @app.get("/search")
    def search(q: str = ""):
        return {"q": q}

    @app.post("/login")
    def login(body: dict):
        return JSONResponse({"error": "bad"}, status_code=401)

    kw.setdefault("evolve_hours", 0)
    app.add_middleware(HarisGuard, data_dir=str(tmp_path), **kw)
    return app


def test_internal_referer_not_blocked(tmp_path):
    c = TestClient(make_app(tmp_path))
    assert c.get("/search", headers={"Referer": "http://192.168.1.10/admin"}).status_code == 200


def test_protocol_expert_blocks_trace(tmp_path):
    c = TestClient(make_app(tmp_path))
    assert c.request("TRACE", "/search").status_code == 403


def test_bot_expert_blocks_scanner_and_bans(tmp_path):
    c = TestClient(make_app(tmp_path))
    assert c.get("/search", headers={"User-Agent": "sqlmap/1.7"}).status_code == 403
    r = c.get("/search", headers={"User-Agent": "Mozilla/5.0"})
    assert r.status_code == 403 and r.json()["error"] == "banned"


def test_bot_expert_blocks_probe_paths(tmp_path):
    c = TestClient(make_app(tmp_path))
    assert c.get("/.env").status_code == 403


def test_bot_expert_bans_404_burst(tmp_path):
    c = TestClient(make_app(tmp_path, rate_limit=1000))
    for i in range(16):
        c.get(f"/nope{i}")
    assert c.get("/search").json().get("error") == "banned"


def test_auth_guard_bans_credential_stuffing(tmp_path):
    c = TestClient(make_app(tmp_path, rate_limit=1000))
    for i in range(11):
        assert c.post("/login", json={"u": f"user{i}", "p": "x"}).status_code == 401
    assert c.get("/search").json().get("error") == "banned"


def test_threat_intel_blocks_listed_ip(tmp_path, monkeypatch):
    feed = "; Spamhaus DROP\n185.220.101.0/24 ; SBL1\n10.0.0.0/8\n2a0b:f4c0:dead::/48\n"
    monkeypatch.setattr(intel, "_fetch", lambda url, **k: feed.encode())
    r = intel.update_intel(tmp_path, feeds={"test": "https://x"})
    assert r["updated"] and r["count"] == 2            # الشبكات الخاصة مستبعدة
    t = ThreatIntelExpert(tmp_path)
    assert t.lookup("185.220.101.77") and t.lookup("2a0b:f4c0:dead::1")
    assert not t.lookup("10.1.2.3") and not t.lookup("8.8.8.8")
    c = TestClient(make_app(tmp_path, trusted_hops=1))
    assert c.get("/search", headers={"X-Forwarded-For": "185.220.101.5"}).status_code == 403
    assert c.get("/search", headers={"X-Forwarded-For": "8.8.4.4"}).status_code == 200


def test_intel_failure_keeps_previous(tmp_path, monkeypatch):
    (tmp_path / "intel_ips.json").write_text(json.dumps({"networks": ["185.220.101.0/24"]}))
    def boom(url, **k):
        raise OSError("offline")
    monkeypatch.setattr(intel, "_fetch", boom)
    r = intel.update_intel(tmp_path)
    assert not r["updated"] and r["kept_previous"] == 1


# ---------------- 9. السلوك الشاذ ----------------
def test_anomaly_expert_learns_normal_profile(tmp_path):
    a = AnomalyExpert(tmp_path, learn_min=20)
    for i in range(30):
        a.learn("/p", [("query", "qty", str(i))])
    assert a.analyze_field("/p", "qty", "17") == []
    hits = a.analyze_field("/p", "qty", "1'\"<>")
    assert hits and hits[0].category == "anomaly"
    assert sum(h.weight for h in hits) < 5            # الشذوذ وحده لا يحجب، لكنه يرجّح


def test_anomaly_combines_with_weak_signal(tmp_path):
    c = TestClient(make_app(tmp_path, learn_min=20))
    for i in range(25):
        assert c.get("/search", params={"q": f"item {i}"}).status_code == 200
    # تعليق SQL بعد اقتباس (وزن 4) لا يحجب وحده، لكن مع شذوذ الحقل يصل للعتبة
    assert c.get("/search", params={"q": "abc'--"}).status_code == 403


# ---------------- 10. الفريق الأحمر والتطور ----------------
def test_redteam_runs_and_reports():
    council = Council(Path("/tmp/haris-test-rt"), RuleEngine())
    r = redteam.run(council.value_score, 5)
    assert r["total"] > 500 and r["detection_rate"] >= 95


def test_benign_corpus_not_blocked():
    council = Council(Path("/tmp/haris-test-bn"), RuleEngine())
    flagged = [b for b in BENIGN_CORPUS if council.value_score(b) >= 5]
    assert not flagged, flagged


def test_candidate_pattern():
    pat, toks = candidate_pattern("exec xp_cmdshell 'whoami'")
    assert toks == ["exec", "xp_cmdshell", "whoami"]
    assert candidate_pattern("select a color from the list") is None   # كلمات عادية لا تكفي


def test_evolve_learns_rule_from_real_attack(tmp_path):
    novel = "exec xp_cmdshell 'whoami'"
    council = Council(tmp_path, RuleEngine(tmp_path / "learned_rules.json"))
    assert council.value_score(novel) < 5                  # هجوم جديد يتهرّب من الدفاعات الحالية
    (tmp_path / "attack_corpus.jsonl").write_text(json.dumps({"category": "sqli", "payload": novel}) + "\n")
    report = evolve(tmp_path)
    assert report["new_rules"] and not report["false_positives_after"]
    assert report["after"]["detection_rate"] >= report["before"]["detection_rate"]
    council2 = Council(tmp_path, RuleEngine(tmp_path / "learned_rules.json"))
    assert council2.value_score(novel) >= 5
    assert council2.value_score("EXEC/**/xp_cmdshell%20'whoami'") >= 5   # وأشكاله المموّهة أيضاً
    assert (tmp_path / "evolution_report.md").exists()


def test_evolve_rejects_rule_that_blocks_real_users(tmp_path):
    # عيّنة حقيقية سليمة من حقول التطبيق تحوي نفس الكلمات → يجب رفض القاعدة
    (tmp_path / "profiles.json").write_text(json.dumps({"/x|note": {
        "n": 200, "mean": 10, "m2": 1, "max_len": 40, "classes": {}, "samples": ["exec xp_cmdshell whoami tutorial"]}}))
    (tmp_path / "attack_corpus.jsonl").write_text(json.dumps({"category": "sqli", "payload": "exec xp_cmdshell 'whoami'"}) + "\n")
    report = evolve(tmp_path)
    assert not report["new_rules"]
    assert any(r["type"] == "rule" for r in report["rejected"])


def test_evolve_traffic_learning_needs_multiple_ips(tmp_path):
    events = [{"action": "suspicious", "ip": ip, "category": "sqli", "sample": "exec xp_cmdshell 'net user'"}
              for ip in ("1.1.1.1", "2.2.2.2")]
    (tmp_path / "haris_events.jsonl").write_text("\n".join(json.dumps(e) for e in events))
    rep = evolve(tmp_path)
    assert rep["proposed_rules"] and not rep["new_rules"]     # عنوانان فقط: مقترحة لا مفعّلة
    with open(tmp_path / "haris_events.jsonl", "a") as f:
        f.write("\n" + json.dumps({**events[0], "ip": "3.3.3.3"}))
    (tmp_path / "learned_rules.json").unlink()
    rep = evolve(tmp_path)
    assert any(r["source"] == "traffic" for r in rep["new_rules"])


def test_waf_hot_reloads_learned_rules(tmp_path):
    c = TestClient(make_app(tmp_path))
    novel = "exec xp_cmdshell 'whoami'"
    assert c.get("/search", params={"q": novel}).status_code == 200
    (tmp_path / "attack_corpus.jsonl").write_text(json.dumps({"category": "sqli", "payload": novel}) + "\n")
    evolve(tmp_path)
    assert c.get("/search", params={"q": novel}).status_code == 403     # بدون إعادة تشغيل


def test_waf_records_attacks_into_corpus(tmp_path):
    c = TestClient(make_app(tmp_path))
    c.get("/search", params={"q": "<script>alert(1)</script>"})
    lines = (tmp_path / "attack_corpus.jsonl").read_text("utf-8").splitlines()
    assert json.loads(lines[0])["category"] == "xss"


# ---------------- تطابق درع PHP مع محرك بايثون ----------------
@pytest.mark.skipif(not shutil.which("php"), reason="php غير مثبت")
def test_php_shield_parity(tmp_path):
    shield = ROOT.parent / "crispy-engine" / "sayyar" / "haris_shield.php"
    if not shield.exists():
        pytest.skip("مستودع crispy-engine غير موجود")
    council = Council(tmp_path, RuleEngine())
    cases = [c[3] for c in redteam.generate(redteam.SEEDS)] + BENIGN_CORPUS
    (tmp_path / "cases.json").write_text(json.dumps(cases))
    script = tmp_path / "p.php"
    script.write_text("<?php include '%s'; foreach (json_decode(file_get_contents('%s'), true) as $v) "
                      "echo (HarisShield::valueScore($v) >= 5 ? 1 : 0);" % (shield, tmp_path / "cases.json"))
    out = subprocess.run(["php", str(script)], capture_output=True, text=True, timeout=120).stdout.strip()
    py = "".join("1" if council.value_score(v) >= 5 else "0" for v in cases)
    mism = [cases[i] for i in range(len(cases)) if out[i] != py[i]]
    assert not mism, mism[:10]
