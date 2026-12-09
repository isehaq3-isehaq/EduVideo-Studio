"""
حارس — جدار حماية تطبيقات (WAF) يعمل كـ ASGI middleware لأي تطبيق FastAPI / Starlette،
ويتخذ القرار عبر «مجلس الخبراء العشرة» (انظر experts.py).

مع كل طلب:
  1. يرفض العناوين المحظورة، ويطبّق حداً لعدد الطلبات.
  2. خبراء الطلب: بروتوكول HTTP، أدوات المسح، حارس الدخول، استخبارات التهديدات.
  3. خبراء القيم لكل حقل: قواعد CRS، محلل SQL، محلل XSS، خبير السلوك الشاذ.
  4. عند الهجوم: صدّ (403) + تسجيل + إنذار/حظر + سدّ افتراضي دائم على الحقل المستهدف
     + حفظ الحمولة في «مكتبة الهجمات» التي يتدرّب عليها الفريق الأحمر.
  5. الطلبات السليمة تُعلّم خبير السلوك الشاذ شكل المدخلات الطبيعية.
  6. الطلبات «شبه المشبوهة» تُسجّل ليحللها محرك التطور ويولّد منها قواعد جديدة.
  7. محرك التطور يعمل دورياً في الخلفية (HARIS_EVOLVE_HOURS) فيطوّر الدفاعات ذاتياً.

الاستخدام:
    from haris import HarisGuard
    app.add_middleware(HarisGuard)
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
import uuid
from collections import defaultdict, deque
from pathlib import Path
from urllib.parse import parse_qsl

from .experts import (AnomalyExpert, AuthGuardExpert, BotExpert, CRSExpert, ProtocolExpert, SQLTokenExpert,
                      ThreatIntelExpert, XSSParserExpert)
from .signatures import CATEGORY_AR, SEAL_CHARS, RuleEngine

INSPECTED_HEADERS = {"user-agent", "referer", "x-forwarded-host", "x-original-url", "x-rewrite-url"}

SECURITY_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
    (b"cross-origin-opener-policy", b"same-origin"),
]
CORPUS_MAX = 5000


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except ValueError:
        return default


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


class HarisState:
    """الحالة الدائمة: العناوين المحظورة، الإنذارات، السدود الافتراضية، السجلات، ومكتبة الهجمات."""

    def __init__(self, data_dir: str | os.PathLike):
        self.dir = Path(data_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.state_file = self.dir / "haris_state.json"
        self.events_file = self.dir / "haris_events.jsonl"
        self.corpus_file = self.dir / "attack_corpus.jsonl"
        self.learned_file = self.dir / "learned_rules.json"
        self.lock = threading.Lock()
        self.data = {"bans": {}, "strikes": {}, "patches": []}
        if self.state_file.exists():
            try:
                self.data.update(json.loads(self.state_file.read_text("utf-8")))
            except (OSError, ValueError):
                pass

    def save(self) -> None:
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, ensure_ascii=False, indent=2), "utf-8")
        os.replace(tmp, self.state_file)

    def log(self, event: dict) -> None:
        with self.lock, self.events_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(event, ensure_ascii=False) + "\n")

    def add_to_corpus(self, category: str, payload: str, source: str) -> None:
        if not payload or len(payload) > 1000:
            return
        with self.lock:
            try:
                if self.corpus_file.exists() and self.corpus_file.stat().st_size > CORPUS_MAX * 300:
                    lines = self.corpus_file.read_text("utf-8").splitlines()[-CORPUS_MAX // 2:]
                    self.corpus_file.write_text("\n".join(lines) + "\n", "utf-8")
                with self.corpus_file.open("a", encoding="utf-8") as f:
                    f.write(json.dumps({"time": _now(), "category": category, "payload": payload, "source": source},
                                       ensure_ascii=False) + "\n")
            except OSError:
                pass

    # ---- الحظر ----
    def is_banned(self, ip: str) -> bool:
        until = self.data["bans"].get(ip)
        if until is None:
            return False
        if until != 0 and until < time.time():
            with self.lock:
                self.data["bans"].pop(ip, None)
                self.save()
            return False
        return True

    def ban(self, ip: str, seconds: int) -> None:
        with self.lock:
            self.data["bans"][ip] = 0 if seconds <= 0 else time.time() + seconds
            self.data["strikes"][ip] = 0
            self.save()

    def strike(self, ip: str, ban_after: int, ban_seconds: int) -> bool:
        """يضيف إنذاراً؛ يرجع True إذا تم حظر العنوان الآن."""
        with self.lock:
            n = self.data["strikes"].get(ip, 0) + 1
            self.data["strikes"][ip] = n
            banned = n >= ban_after
            if banned:
                self.data["bans"][ip] = 0 if ban_seconds <= 0 else time.time() + ban_seconds
                self.data["strikes"][ip] = 0
            self.save()
        return banned

    def unban(self, ip: str) -> bool:
        with self.lock:
            found = self.data["bans"].pop(ip, None) is not None
            self.data["strikes"].pop(ip, None)
            self.save()
        return found

    # ---- السدود الافتراضية ----
    def patches_for(self, route: str, param: str) -> list[dict]:
        return [p for p in self.data["patches"] if p["route"] == route and p["param"] == param]

    def add_patch(self, route: str, param: str, category: str, sample: str) -> dict | None:
        with self.lock:
            for p in self.data["patches"]:
                if p["route"] == route and p["param"] == param and p["category"] == category:
                    return None
            patch = {"id": uuid.uuid4().hex[:8], "route": route, "param": param, "category": category,
                     "sealed_chars": SEAL_CHARS.get(category, ""), "created": _now(), "trigger_sample": sample[:120]}
            self.data["patches"].append(patch)
            self.save()
        return patch

    def remove_patch(self, patch_id: str) -> bool:
        with self.lock:
            before = len(self.data["patches"])
            self.data["patches"] = [p for p in self.data["patches"] if p["id"] != patch_id]
            changed = len(self.data["patches"]) != before
            self.save()
        return changed


def _flatten(obj, prefix: str = ""):
    """يحوّل JSON متداخلاً إلى أزواج (اسم الحقل، القيمة النصية)."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _flatten(v, f"{prefix}.{k}" if prefix else str(k))
            yield (f"{prefix}.{k}#key" if prefix else f"{k}#key", str(k))
    elif isinstance(obj, list):
        for v in obj:
            yield from _flatten(v, f"{prefix}[]")
    elif obj is not None:
        yield (prefix or "body", str(obj))


class Council:
    """مجلس الخبراء: يجمع آراء الخبراء ويصدر الحكم."""

    def __init__(self, data_dir: Path, engine: RuleEngine, learn_min: int = 100):
        self.engine = engine
        self.crs = CRSExpert(engine)
        self.sql = SQLTokenExpert()
        self.xss = XSSParserExpert()
        self.protocol = ProtocolExpert()
        self.bots = BotExpert()
        self.auth = AuthGuardExpert(login_paths=tuple(os.getenv("HARIS_LOGIN_PATHS", "/login,/token,/auth,/signin").split(",")))
        self.intel = ThreatIntelExpert(data_dir)
        self.anomaly = AnomalyExpert(data_dir, learn_min=learn_min,
                                     keep_samples=os.getenv("HARIS_KEEP_SAMPLES", "1") == "1")

    def value_hits(self, value: str, route: str = "", param: str = "", with_anomaly: bool = True):
        hits = self.crs.analyze_value(value)
        norm = self.engine.normalize(value)
        hits += self.sql.analyze_value(value, norm)
        hits += self.xss.analyze_value(value, norm)
        if with_anomaly and route:
            hits += self.anomaly.analyze_field(route, param, value)
        return hits

    def value_score(self, value: str) -> int:
        """درجة الخطورة لقيمة واحدة (يستخدمها الفريق الأحمر)."""
        return sum(h.weight for h in self.value_hits(value, with_anomaly=False))

    def request_hits(self, ctx):
        return (self.protocol.analyze_request(ctx) + self.bots.analyze_request(ctx)
                + self.auth.analyze_request(ctx) + self.intel.analyze_request(ctx))


class HarisGuard:
    def __init__(
        self,
        app,
        *,
        data_dir: str | None = None,
        mode: str | None = None,             # "block" أو "monitor" (رصد فقط بدون حجب)
        threshold: int | None = None,        # مجموع الأوزان اللازم للحجب
        ban_after: int | None = None,        # عدد المحاولات قبل حظر العنوان
        ban_seconds: int | None = None,      # مدة الحظر (0 = دائم)
        rate_limit: int | None = None,       # أقصى عدد طلبات لكل عنوان في الدقيقة
        trusted_hops: int | None = None,     # عدد البروكسيات الموثوقة أمام التطبيق (Cloud Run = 1)
        max_body: int | None = None,         # أقصى حجم لجسم الطلب بالبايت
        learn_min: int | None = None,        # عدد القيم اللازم قبل أن يحكم خبير السلوك الشاذ
        evolve_hours: float | None = None,   # كل كم ساعة يعمل محرك التطور تلقائياً (0 = يدوي فقط)
        exempt_paths: tuple[str, ...] = (),
    ):
        self.app = app
        self.mode = (mode or os.getenv("HARIS_MODE", "block")).lower()
        self.threshold = threshold or _env_int("HARIS_THRESHOLD", 5)
        self.ban_after = ban_after or _env_int("HARIS_BAN_AFTER", 3)
        self.ban_seconds = ban_seconds if ban_seconds is not None else _env_int("HARIS_BAN_SECONDS", 3600)
        self.rate_limit = rate_limit or _env_int("HARIS_RATE_LIMIT", 60)
        self.trusted_hops = trusted_hops if trusted_hops is not None else _env_int("HARIS_TRUSTED_HOPS", 0)
        self.max_body = max_body or _env_int("HARIS_MAX_BODY", 1_000_000)
        self.exempt_paths = exempt_paths
        self.state = HarisState(data_dir or os.getenv("HARIS_DATA_DIR", "/tmp/haris"))
        try:   # استرجاع ما تعلّمه النظام سابقاً (إن كان HARIS_GCS_BUCKET معرّفاً)
            from .persistence import pull
            pull(self.state.dir)
        except Exception as e:
            self.state.log({"time": _now(), "category": "persistence_error", "action": "error", "error": repr(e)[:200]})
        self.engine = RuleEngine(self.state.learned_file)
        self.council = Council(self.state.dir, self.engine,
                               learn_min if learn_min is not None else _env_int("HARIS_LEARN_MIN", 100))
        self._hits: dict[str, deque] = defaultdict(deque)
        self._rl_lock = threading.Lock()
        hours = evolve_hours if evolve_hours is not None else float(os.getenv("HARIS_EVOLVE_HOURS", "24"))
        if hours > 0:
            self._start_evolution(hours)

    # ------------------------------------------------------------------
    def _start_evolution(self, hours: float) -> None:
        def loop():
            from .evolve import evolve   # استيراد متأخر لتجنب الحلقات
            time.sleep(min(600, hours * 3600))
            while True:
                try:
                    self.council.anomaly.save()
                    evolve(self.state.dir, online=True)
                except Exception as e:   # التطور لا يجب أن يُسقط التطبيق أبداً
                    self.state.log({"time": _now(), "category": "evolution_error", "action": "error", "error": repr(e)[:300]})
                time.sleep(hours * 3600)
        threading.Thread(target=loop, name="haris-evolution", daemon=True).start()

    def _client_ip(self, scope) -> str:
        if self.trusted_hops > 0:
            for name, value in scope.get("headers", []):
                if name == b"x-forwarded-for":
                    parts = [p.strip() for p in value.decode("latin-1").split(",") if p.strip()]
                    if parts:
                        return parts[max(0, len(parts) - self.trusted_hops)]
        client = scope.get("client")
        return client[0] if client else "unknown"

    def _rate_limited(self, ip: str) -> bool:
        now = time.monotonic()
        with self._rl_lock:
            q = self._hits[ip]
            while q and now - q[0] > 60:
                q.popleft()
            q.append(now)
            return len(q) > self.rate_limit

    def _collect_inputs(self, scope, body: bytes):
        """يرجع (قائمة (الموقع، اسم الحقل، القيمة)، ترويسات الطلب)."""
        headers: dict[str, list[str]] = defaultdict(list)
        items = [("path", "__path__", scope.get("path", ""))]
        raw_path = scope.get("raw_path")
        if raw_path:
            items.append(("path", "__path__", raw_path.decode("latin-1")))
        qs = scope.get("query_string", b"").decode("latin-1")
        for k, v in parse_qsl(qs, keep_blank_values=True):
            items.append(("query", k, v))
            items.append(("query", f"{k}#key", k))
        for name, value in scope.get("headers", []):
            n, v = name.decode("latin-1").lower(), value.decode("latin-1")
            headers[n].append(v)
            if n in INSPECTED_HEADERS:
                items.append(("header", n, v))
            elif n == "cookie":
                for part in v.split(";"):
                    if "=" in part:
                        ck, cv = part.split("=", 1)
                        items.append(("cookie", ck.strip(), cv.strip()))
        ctype = (headers.get("content-type") or [""])[0].lower()
        if body:
            text = body.decode("utf-8", errors="replace")
            if "application/json" in ctype:
                try:
                    items.extend(("body", k, v) for k, v in _flatten(json.loads(text)))
                except ValueError:
                    items.append(("body", "__raw__", text))
            elif "application/x-www-form-urlencoded" in ctype:
                for k, v in parse_qsl(text, keep_blank_values=True):
                    items.append(("body", k, v))
            elif "multipart/form-data" in ctype:
                # لا نفحص محتوى الملفات الثنائية؛ فقط أسماء الحقول والملفات والقيم النصية القصيرة
                for m in re.finditer(r'name="([^"]*)"(?:; filename="([^"]*)")?\r\n(?:Content-Type:[^\r]*\r\n)?\r\n(.{0,2000}?)\r\n--', text, re.S):
                    fname, filename, val = m.group(1), m.group(2), m.group(3)
                    if filename is not None:
                        items.append(("body", f"{fname}#filename", filename))
                    else:
                        items.append(("body", fname, val))
            elif "xml" in ctype or text.lstrip().startswith("<?xml"):
                items.append(("body", "__xml__", text[:20000]))
            else:
                items.append(("body", "__raw__", text[:20000]))
        return items, headers

    def _evaluate(self, route: str, items):
        """يرجع (هجوم؟، تفاصيل أخطر حقل)."""
        worst = None
        for loc, name, value in items:
            # 1) السدود الافتراضية الموجودة على هذا الحقل
            if loc in ("query", "body", "cookie"):
                for patch in self.state.patches_for(route, name):
                    norm = self.engine.normalize(value)
                    sealed = [c for c in patch["sealed_chars"] if c in norm]
                    cat_hits = [h for h in self.council.value_hits(value, with_anomaly=False) if h.category == patch["category"]]
                    if sealed or cat_hits:
                        return True, {
                            "location": loc, "param": name, "category": "virtual_patch",
                            "patched_category": patch["category"], "patch_id": patch["id"],
                            "score": 99, "signatures": [h.description for h in cat_hits] or ["حرف مُسدّ: " + repr("".join(sealed))],
                            "experts": ["virtual_patch"], "sample": value[:120], "payload": value[:1000],
                        }
            # 2) آراء الخبراء
            hits = self.council.value_hits(value, route if loc in ("query", "body") else "", name)
            if loc == "header":
                # الترويسات (مثل Referer) تحمل عناوين الموقع نفسه طبيعياً؛ قواعد SSRF لا تنطبق عليها
                hits = [h for h in hits if h.category != "ssrf"]
            if not hits:
                continue
            s = sum(h.weight for h in hits)
            if worst is None or s > worst["score"]:
                attack_hits = [h for h in hits if h.category != "anomaly"] or hits
                top = max(attack_hits, key=lambda h: h.weight)
                worst = {
                    "location": loc, "param": name, "category": top.category, "score": s,
                    "signatures": [h.description for h in hits], "experts": sorted({h.expert for h in hits}),
                    "sample": top.sample, "payload": value[:1000],
                }
        if worst and worst["score"] >= self.threshold:
            return True, worst
        return False, worst

    # ------------------------------------------------------------------
    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or (self.exempt_paths and scope.get("path", "").startswith(self.exempt_paths)):
            return await self.app(scope, receive, send)

        self.engine.maybe_reload()   # تحميل ما تعلّمه محرك التطور دون إعادة تشغيل
        ip = self._client_ip(scope)
        route = scope.get("path", "")
        method = scope.get("method", "")

        if self.state.is_banned(ip):
            return await self._deny(send, 403, "banned", "تم حظر عنوانك بسبب محاولات اختراق متكررة.")

        if self._rate_limited(ip):
            self.state.log({"time": _now(), "ip": ip, "method": method, "route": route,
                            "category": "rate_limit", "action": "blocked"})
            return await self._deny(send, 429, "rate_limit", "طلبات كثيرة جداً، حاول لاحقاً.")

        # قراءة جسم الطلب كاملاً (بحد أقصى) ثم إعادة تمريره للتطبيق
        chunks, size, more = [], 0, True
        while more:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > self.max_body:
                return await self._deny(send, 413, "body_too_large", "حجم الطلب أكبر من المسموح.")
            chunks.append(chunk)
            more = message.get("more_body", False)
        body = b"".join(chunks)

        items, headers = self._collect_inputs(scope, body)
        qs = scope.get("query_string", b"").decode("latin-1")
        ctx = {"ip": ip, "method": method, "path": route, "headers": headers,
               "raw_url": route + ("?" + qs if qs else ""), "param_count": len(items)}

        # آراء خبراء الطلب (بروتوكول، روبوتات، دخول، استخبارات)
        req_hits = self.council.request_hits(ctx)
        req_score = sum(h.weight for h in req_hits)
        attack, info = self._evaluate(route, items)
        if not attack and req_score >= self.threshold:
            top = max(req_hits, key=lambda h: h.weight)
            attack, info = True, {"location": "request", "param": "", "category": top.category, "score": req_score,
                                  "signatures": [h.description for h in req_hits],
                                  "experts": sorted({h.expert for h in req_hits}), "sample": top.sample, "payload": ""}

        if attack:
            incident = uuid.uuid4().hex[:12]
            payload = info.pop("payload", "")
            event = {"time": _now(), "incident": incident, "ip": ip, "method": method, "route": route, **info,
                     "category_ar": CATEGORY_AR.get(info["category"], info["category"]),
                     "action": "blocked" if self.mode == "block" else "monitored"}
            if info["category"] not in ("virtual_patch", "anomaly"):
                self.state.add_to_corpus(info["category"], payload, "live")
            if self.mode == "block":
                if info["category"] not in ("virtual_patch", "anomaly") and info["location"] in ("query", "body", "cookie") \
                        and not info["param"].endswith("#key"):
                    patch = self.state.add_patch(route, info["param"], info["category"], info["sample"])
                    if patch:
                        event["new_patch"] = patch["id"]
                if info["location"] == "request" and info["category"] in ("threat_intel", "scanner", "brute_force"):
                    # عنوان خطِر أو أداة مسح أو تخمين: حظر فوري
                    self.state.ban(ip, self.ban_seconds)
                    event["ip_banned"] = True
                elif info["category"] != "virtual_patch" and self.state.strike(ip, self.ban_after, self.ban_seconds):
                    # الصد بسبب سد افتراضي فقط لا يُحتسب إنذاراً (حتى لا يُحظر مستخدم شرعي كتب حرفاً مُسدّاً)
                    event["ip_banned"] = True
            self.state.log(event)
            if self.mode == "block":
                return await self._deny(send, 403, "attack_blocked",
                                        "تم صدّ الطلب بواسطة حارس لاحتوائه على نمط هجوم.", incident)

        # طلب شبه مشبوه: يُسجّل ليتعلّم منه محرك التطور
        suspicious = (not attack and info is not None and info.get("score", 0) >= 2
                      and info.get("category") != "anomaly" and info.get("location") in ("query", "body", "cookie"))
        if suspicious:
            self.state.log({"time": _now(), "ip": ip, "method": method, "route": route, "action": "suspicious",
                            "category": info["category"], "param": info["param"], "score": info["score"],
                            "experts": info.get("experts", []), "sample": info["payload"][:500]})

        status_holder = {}
        sent = False

        async def replay():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                status_holder["status"] = message["status"]
                headers_out = list(message.get("headers", []))
                existing = {h[0].lower() for h in headers_out}
                headers_out += [h for h in SECURITY_HEADERS if h[0] not in existing]
                message = {**message, "headers": headers_out}
            await send(message)

        result = await self.app(scope, replay, send_with_headers)

        # ما بعد الاستجابة: التعلّم وخبراء السلوك
        status = status_holder.get("status", 0)
        if status and status < 400 and not suspicious and not attack:
            self.council.anomaly.learn(route, items)
        if self.council.bots.observe_response(ip, status):
            self.state.ban(ip, self.ban_seconds)
            self.state.log({"time": _now(), "ip": ip, "route": route, "category": "scanner", "action": "banned",
                            "signatures": ["مسح مسارات: أخطاء 404 كثيرة خلال دقيقة"], "experts": ["bot_hunter"], "ip_banned": True})
        if self.council.auth.observe_response(ip, status):
            self.state.ban(ip, self.ban_seconds)
            self.state.log({"time": _now(), "ip": ip, "route": route, "category": "brute_force", "action": "banned",
                            "signatures": ["رفض دخول متكرر (حشو بيانات دخول)"], "experts": ["auth_guard"], "ip_banned": True})
        return result

    @staticmethod
    async def _deny(send, status: int, code: str, message: str, incident: str | None = None):
        payload = {"error": code, "message": message}
        if incident:
            payload["incident"] = incident
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", b"application/json; charset=utf-8"),
                                (b"content-length", str(len(body)).encode())] + SECURITY_HEADERS})
        await send({"type": "http.response.body", "body": body})
