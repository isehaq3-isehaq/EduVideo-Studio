"""
حارس — ماسح الثغرات الثابت (SAST) لمشاريع Python (FastAPI) و PHP.

يفحص الكود المصدري دون تشغيله ويُخرج تقريراً عربياً بالثغرات ودرجة خطورتها وطريقة سدّها.
- Python: تحليل شجرة الكود (AST) مع تتبّع مدخلات المستخدم من نقاط الاتصال إلى مسارات الملفات.
- PHP: قواعد أنماط لأشهر ثغرات OWASP.
- عام: أسرار مكشوفة، Dockerfile، تثبيت إصدارات المكتبات.
"""
from __future__ import annotations

import ast
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEVERITY_AR = {"critical": "حرجة", "high": "عالية", "medium": "متوسطة", "low": "منخفضة"}
SKIP_DIRS = {".git", "node_modules", "vendor", "__pycache__", ".venv", "venv", "haris", "tests"}


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    file: str
    line: int
    snippet: str
    fix: str
    extra: dict = field(default_factory=dict)


# ======================================================================
# قواعد عامة: الأسرار المكشوفة
# ======================================================================
SECRET_PATTERNS = [
    (r"AIza[0-9A-Za-z\-_]{35}", "مفتاح Google API"),
    (r"AKIA[0-9A-Z]{16}", "مفتاح AWS"),
    (r"sk-[A-Za-z0-9_\-]{20,}", "مفتاح OpenAI/Anthropic"),
    (r"xox[baprs]-[A-Za-z0-9\-]{10,}", "رمز Slack"),
    (r"gh[pousr]_[A-Za-z0-9]{36}", "رمز GitHub"),
    (r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "مفتاح خاص"),
    (r"""(?i)\b(password|passwd|pwd|secret|api_?key|token)\b\s*[:=]>?\s*['"][^'"\s$]{6,}['"]""", "كلمة مرور/مفتاح مكتوب داخل الكود"),
]


def scan_secrets(rel: str, lines: list[str]) -> list[Finding]:
    out = []
    for i, line in enumerate(lines, 1):
        for pat, name in SECRET_PATTERNS:
            if re.search(pat, line):
                if re.search(r"(getenv|environ|placeholder|example|VOICE_ID_|your_|xxx)", line, re.I):
                    continue
                out.append(Finding("SEC001", "critical", f"سرّ مكشوف في الكود: {name}", rel, i, line.strip()[:160],
                                   "انقل السر إلى متغير بيئة أو Secret Manager، ثم ألغِ المفتاح الحالي وأصدر مفتاحاً جديداً فوراً."))
                break
    return out


# ======================================================================
# Python / FastAPI (تحليل AST)
# ======================================================================
ROUTE_DECORATORS = {"get", "post", "put", "delete", "patch", "api_route", "websocket"}


class _PyAnalyzer:
    def __init__(self, rel: str, source: str):
        self.rel = rel
        self.lines = source.splitlines()
        self.tree = ast.parse(source)
        self.findings: list[Finding] = []
        self.functions = {n.name: n for n in ast.walk(self.tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        self.sanitized: set[str] = set()   # "param.attr" مُتحقق منها بنمط صارم أو Literal
        self.models = self._validated_model_fields()

    def _validated_model_fields(self) -> dict[str, set[str]]:
        """حقول نماذج Pydantic المقيّدة بـ Field(pattern=...) أو Literal أو int/float محدود."""
        out = {}
        for node in ast.walk(self.tree):
            if isinstance(node, ast.ClassDef) and any(getattr(b, "id", "") == "BaseModel" for b in node.bases):
                safe = set()
                for st in node.body:
                    if not isinstance(st, ast.AnnAssign) or not isinstance(st.target, ast.Name):
                        continue
                    ann = st.annotation
                    if isinstance(ann, ast.Subscript) and getattr(ann.value, "id", "") == "Literal":
                        safe.add(st.target.id)
                    elif isinstance(ann, ast.Name) and ann.id in {"int", "float", "bool"}:
                        safe.add(st.target.id)
                    elif isinstance(st.value, ast.Call) and getattr(st.value.func, "id", "") == "Field" \
                            and any(k.arg in {"pattern", "regex"} for k in st.value.keywords):
                        safe.add(st.target.id)
                out[node.name] = safe
        return out

    def add(self, rule, sev, title, node, fix, **extra):
        line = getattr(node, "lineno", 0)
        snippet = self.lines[line - 1].strip()[:160] if 0 < line <= len(self.lines) else ""
        key = (rule, line)
        if any((f.rule, f.line) == key for f in self.findings):
            return
        self.findings.append(Finding(rule, sev, title, self.rel, line, snippet, fix, extra))

    # ---------- نقاط الاتصال ----------
    @staticmethod
    def _route_of(fn):
        for d in fn.decorator_list:
            if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in ROUTE_DECORATORS:
                path = d.args[0].value if d.args and isinstance(d.args[0], ast.Constant) else "?"
                return d.func.attr.upper(), path
        return None

    def routes(self):
        for fn in self.functions.values():
            r = self._route_of(fn)
            if r:
                yield fn, r

    def check_auth(self):
        app_level = any(isinstance(n, ast.Call) and getattr(n.func, "id", "") in {"FastAPI", "APIRouter"}
                        and any(k.arg == "dependencies" for k in n.keywords) for n in ast.walk(self.tree))
        guard_calls = {"Depends", "Security", "Header"}
        for fn, (method, path) in self.routes():
            defaults = fn.args.defaults + [d for d in fn.args.kw_defaults if d is not None]
            protected = app_level or any(
                isinstance(d, ast.Call) and getattr(d.func, "id", getattr(d.func, "attr", "")) in guard_calls for d in defaults
            ) or any(isinstance(d, ast.Call) and any(k.arg == "dependencies" for k in d.keywords) for d in fn.decorator_list)
            if not protected:
                self.add("PY001", "high", f"نقطة الاتصال {method} {path} بدون أي مصادقة", fn,
                         "أضف تحقّقاً من هوية المستدعي (API key في الترويسة عبر Depends، أو OAuth/JWT، أو IAM في Cloud Run) "
                         "حتى لا يستطيع أي شخص استدعاءها واستهلاك حصص Gemini/ElevenLabs على حسابك.")

    # ---------- تتبّع مدخلات المستخدم (taint) ----------
    def _tainted_params_of_route(self, fn):
        names = set()
        for a in fn.args.args:
            ann = getattr(a.annotation, "id", None)
            for attr in self.models.get(ann, ()):
                self.sanitized.add(f"{a.arg}.{attr}")
        for a in fn.args.args:
            if a.annotation is not None and isinstance(a.annotation, ast.Name) and a.annotation.id not in {"BackgroundTasks", "Request"}:
                names.add(a.arg)
            elif a.annotation is not None and isinstance(a.annotation, ast.Name) and a.annotation.id == "Request":
                names.add(a.arg)
        return names

    SANITIZERS = {"basename", "secure_filename", "uuid4", "int", "float", "len", "bool", "hexdigest", "quote", "escape"}

    def _expr_uses(self, expr, tainted: set) -> str | None:
        # الدوال المُعقِّمة تقطع تدفّق المدخلات الملوّثة
        if isinstance(expr, ast.Call):
            fname = expr.func.attr if isinstance(expr.func, ast.Attribute) else getattr(expr.func, "id", "")
            if fname in self.SANITIZERS:
                return None
        children = [expr]
        while children:
            n = children.pop()
            if isinstance(n, ast.Call):
                fname = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")
                if fname in self.SANITIZERS:
                    continue
            if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id in tainted:
                key = f"{n.value.id}.{n.attr}"
                if key in self.sanitized:
                    continue
                return key
            if isinstance(n, ast.Name) and n.id in tainted:
                return n.id
            children.extend(ast.iter_child_nodes(n))
        return None

    def _check_fn_for_sinks(self, fn, tainted: set, depth: int, chain: list[str]):
        if depth > 4 or not tainted:
            return
        # تمدد الـ taint عبر الإسناد البسيط
        for node in ast.walk(fn):
            if isinstance(node, ast.Assign) and self._expr_uses(node.value, tainted):
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        tainted = tainted | {t.id}
        for node in ast.walk(fn):
            # f-string يبني مساراً من مُدخل المستخدم
            if isinstance(node, ast.JoinedStr):
                literal = "".join(v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
                used = self._expr_uses(node, tainted)
                if used and ("/" in literal or literal.endswith((".mp4", ".png", ".mp3", ".txt", ".json"))):
                    self.add("PY002", "critical", f"اجتياز مسارات: مُدخل المستخدم ({used}) يُستخدم لبناء مسار ملف", node,
                             "لا تبنِ المسارات من مدخلات المستخدم مباشرة. تحقّق من القيمة بقائمة سماح/تعبير صارم "
                             "مثل ^[A-Za-z0-9_-]+\\.(png|jpg)$، واستخدم os.path.basename، أو ولّد اسماً عشوائياً بـ uuid4.",
                             chain=" ← ".join(chain))
            if isinstance(node, ast.Call):
                fname = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
                used = any(self._expr_uses(a, tainted) for a in list(node.args) + [k.value for k in node.keywords])
                if used and fname in {"system", "popen", "run", "call", "check_output", "Popen"}:
                    self.add("PY003", "critical", "حقن أوامر نظام من مُدخل المستخدم", node,
                             "مرّر الأوامر كقائمة دون shell=True، ولا تُدخل نص المستخدم في أوامر النظام.")
                if used and fname in {"eval", "exec"}:
                    self.add("PY004", "critical", "تنفيذ كود ديناميكي من مُدخل المستخدم", node, "احذف eval/exec واستخدم ast.literal_eval أو json.loads.")
                if used and fname in {"execute", "executemany"} and node.args and isinstance(node.args[0], (ast.JoinedStr, ast.BinOp)):
                    self.add("PY005", "critical", "حقن SQL: استعلام مبني بدمج النصوص", node, "استخدم استعلامات مُعاملة (parameterized) مثل execute(sql, (value,)).")
                if used and fname in {"get", "post", "put", "request", "urlopen"} and isinstance(node.func, ast.Attribute) \
                        and getattr(node.func.value, "id", "") in {"requests", "httpx", "urllib"}:
                    self.add("PY006", "high", "SSRF محتمل: رابط طلب خارجي مبني من مُدخل المستخدم", node, "اسمح فقط بنطاقات محددة وارفض العناوين الداخلية.")
                # انتقال الـ taint إلى الدوال المحلية
                callee = self.functions.get(fname)
                if callee is not None and callee is not fn:
                    params = [a.arg for a in callee.args.args]
                    new_t = set()
                    for idx, a in enumerate(node.args):
                        if idx < len(params) and self._expr_uses(a, tainted):
                            new_t.add(params[idx])
                    for k in node.keywords:
                        if k.arg in params and self._expr_uses(k.value, tainted):
                            new_t.add(k.arg)
                    if new_t:
                        self._check_fn_for_sinks(callee, new_t, depth + 1, chain + [callee.name])

    def check_taint(self):
        for fn, _ in self.routes():
            self._check_fn_for_sinks(fn, self._tainted_params_of_route(fn), 0, [fn.name])

    # ---------- قواعد أخرى ----------
    def check_misc(self):
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call):
                fname = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
                kw = {k.arg: k.value for k in node.keywords}
                if fname == "HTTPException" and "detail" in kw:
                    d = kw["detail"]
                    if isinstance(d, ast.Call) and getattr(d.func, "id", "") in {"str", "repr"}:
                        self.add("PY010", "medium", "تسريب تفاصيل الأخطاء الداخلية للمستخدم", node,
                                 "سجّل الاستثناء داخلياً (logging.exception) وأرجع رسالة عامة مع رقم مرجعي فقط.")
                if isinstance(node.func, ast.Attribute) and getattr(node.func.value, "id", "") == "requests" \
                        and fname in {"get", "post", "put", "delete", "patch", "request"} and "timeout" not in kw:
                    self.add("PY011", "low", "طلب HTTP خارجي بدون مهلة (timeout)", node,
                             "أضف timeout=30 مثلاً؛ بدونها قد يتعلّق الخادم ويُستنزف (DoS).")
                if fname in {"loads", "load"} and getattr(getattr(node.func, "value", None), "id", "") in {"pickle", "marshal"}:
                    self.add("PY012", "high", "فك تسلسل غير آمن (pickle)", node, "لا تستخدم pickle مع بيانات غير موثوقة؛ استخدم JSON.")
                if fname == "load" and getattr(getattr(node.func, "value", None), "id", "") == "yaml" and "Loader" not in kw:
                    self.add("PY013", "high", "yaml.load بدون SafeLoader", node, "استخدم yaml.safe_load.")
                if "shell" in kw and isinstance(kw["shell"], ast.Constant) and kw["shell"].value is True:
                    self.add("PY014", "high", "تشغيل أوامر عبر shell=True", node, "مرّر الأمر كقائمة دون shell=True.")
            if isinstance(node, ast.Attribute) and node.attr == "public_url":
                self.add("PY015", "medium", "إرجاع رابط عام لملف في التخزين السحابي", node,
                         "يتطلب ذلك جعل الـ bucket عاماً. الأفضل: bucket خاص + رابط موقّع مؤقت (generate_signed_url).")
            if isinstance(node, ast.ClassDef) and any(getattr(b, "id", "") == "BaseModel" for b in node.bases):
                for stmt in node.body:
                    if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.annotation, ast.Name) \
                            and stmt.annotation.id in {"str", "int", "float"} \
                            and not (isinstance(stmt.value, ast.Call) and getattr(stmt.value.func, "id", "") == "Field"):
                        self.add("PY016", "medium", f"الحقل '{stmt.target.id}' في {node.name} بلا حدود للطول/القيمة", stmt,
                                 "استخدم Field(min_length=..., max_length=..., ge=..., le=..., pattern=...) لرفض المدخلات الضخمة أو الشاذة.")

    def run(self):
        self.check_auth()
        self.check_taint()
        self.check_misc()
        return self.findings


def scan_python(rel: str, source: str) -> list[Finding]:
    try:
        return _PyAnalyzer(rel, source).run()
    except SyntaxError as e:
        return [Finding("PY000", "low", "تعذّر تحليل الملف (خطأ صياغة)", rel, e.lineno or 0, str(e), "أصلح خطأ الصياغة.")]


# ======================================================================
# PHP
# ======================================================================
USER_INPUT = r"\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER\[['\"](HTTP_|REQUEST_URI|QUERY_STRING|PHP_SELF))"
PHP_RULES = [
    ("PHP001", "critical", "حقن SQL: متغير مدمج داخل استعلام مباشر",
     r"(->\s*(query|exec)\s*\(\s*(\"[^\"]*\$\w|['\"][^'\"]*['\"]\s*\.\s*\$)|mysqli?_query\s*\([^;]*(\"[^\"]*\$\w|\.\s*\$))",
     "استخدم $pdo->prepare() مع علامات ? ثم execute([...])."),
    ("PHP002", "high", "XSS: طباعة مُدخل المستخدم دون ترميز",
     r"(echo|print|<\?=)\s*[^;]*" + USER_INPUT, "استخدم htmlspecialchars($v, ENT_QUOTES, 'UTF-8') عند الطباعة."),
    ("PHP003", "critical", "تضمين ملف من مُدخل المستخدم (LFI/RFI)",
     r"\b(include|require)(_once)?\b\s*\(?[^;]*" + USER_INPUT, "لا تضمّن ملفات بأسماء من المستخدم؛ استخدم قائمة سماح ثابتة."),
    ("PHP004", "critical", "تنفيذ كود ديناميكي", r"\b(eval|assert|create_function)\s*\(\s*\$|preg_replace\s*\(\s*['\"](.).*\2[a-z]*e[a-z]*['\"]",
     "احذف eval/assert الديناميكي."),
    ("PHP005", "critical", "حقن أوامر نظام", r"\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\([^)]*\$|`[^`]*\$\w+[^`]*`",
     "تجنّب أوامر النظام، أو استخدم escapeshellarg لكل وسيط."),
    ("PHP006", "critical", "فك تسلسل غير آمن", r"unserialize\s*\([^)]*" + USER_INPUT, "استخدم json_decode بدلاً من unserialize."),
    ("PHP007", "high", "تخزين كلمات المرور بخوارزمية ضعيفة", r"\b(md5|sha1)\s*\([^)]*pass", "استخدم password_hash() و password_verify()."),
    ("PHP008", "high", "تعطيل التحقق من شهادة SSL", r"CURLOPT_SSL_VERIFY(PEER|HOST)\s*,\s*(false|0)\b", "اترك التحقق مفعّلاً (true / 2)."),
    ("PHP009", "medium", "إعادة توجيه مفتوحة (Open Redirect)", r"header\s*\(\s*['\"]Location:[^;]*" + USER_INPUT, "اسمح بالتوجيه لمسارات داخلية فقط."),
    ("PHP010", "low", "مفتاح API يُرسَل داخل رابط الطلب (يظهر في السجلات)", r"[?&]key=['\"]?\s*\.\s*\$?[A-Z_a-z]+",
     "أرسل المفتاح في ترويسة (مثل x-goog-api-key) بدل وضعه في الرابط."),
    ("PHP011", "medium", "عرض الأخطاء مفعّل", r"ini_set\s*\(\s*['\"]display_errors['\"]\s*,\s*['\"]?(1|on|true)", "عطّل display_errors في الإنتاج."),
    ("PHP012", "high", "رفع ملف دون التحقق من النوع الحقيقي", r"move_uploaded_file\s*\(", "تحقق من النوع بـ finfo، وولّد اسماً عشوائياً، واحفظ خارج مجلد الويب."),
    ("PHP013", "medium", "مقارنة رمز سري بـ == بدلاً من hash_equals", r"(token|csrf|secret|hash)[^=\n]{0,40}[!=]==?\s*\$_(POST|GET|REQUEST)", "استخدم hash_equals()."),
]


def scan_php(rel: str, source: str) -> list[Finding]:
    out = []
    lines = source.splitlines()
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith(("//", "#", "*")):
            continue
        for rule, sev, title, pat, fix in PHP_RULES:
            if re.search(pat, line, re.I):
                if rule == "PHP002" and "htmlspecialchars" in line:
                    continue
                if rule == "PHP012" and "finfo" in source:
                    continue
                out.append(Finding(rule, sev, title, rel, i, stripped[:160], fix))
    # ملف يعالج POST دون أي حماية CSRF
    if re.search(r"\$_POST\[", source) and not re.search(r"csrf", source, re.I):
        line = next((i for i, l in enumerate(lines, 1) if "$_POST[" in l), 1)
        out.append(Finding("PHP020", "high", "معالجة نموذج POST بدون حماية CSRF", rel, line, lines[line - 1].strip()[:160],
                           "أنشئ رمز CSRF في الجلسة وتحقق منه بـ hash_equals في كل طلب POST."))
    # صفحة تتعامل مع قاعدة البيانات دون فحص تسجيل الدخول
    if re.search(r"\$pdo|mysqli", source) and re.search(r"\$_(POST|GET)\[", source) \
            and not re.search(r"\$_SESSION\[['\"](user_id|role|logged)", source):
        out.append(Finding("PHP021", "high", "صفحة تقرأ/تعدّل البيانات دون التحقق من تسجيل الدخول", rel, 1, lines[0][:160] if lines else "",
                           "تحقق من $_SESSION['user_id'] والصلاحية في أعلى الصفحة وأعد التوجيه لـ login.php."))
    return out


# ======================================================================
# Dockerfile و المتطلبات
# ======================================================================
def scan_dockerfile(rel: str, source: str) -> list[Finding]:
    out = []
    if not re.search(r"^\s*USER\s+(?!root)\S+", source, re.M | re.I):
        out.append(Finding("DOCK001", "medium", "الحاوية تعمل بصلاحيات root", rel, 1, source.splitlines()[0] if source else "",
                           "أنشئ مستخدماً عادياً (useradd) وأضف USER appuser قبل CMD لتقليل أثر أي اختراق."))
    for i, l in enumerate(source.splitlines(), 1):
        if re.search(r"(ENV|ARG)\s+\w*(KEY|SECRET|TOKEN|PASSWORD)\w*\s*=?\s*\S+", l, re.I):
            out.append(Finding("DOCK002", "critical", "سر مضمّن داخل Dockerfile", rel, i, l.strip(), "مرّر الأسرار وقت التشغيل عبر Secret Manager."))
    return out


def scan_requirements(rel: str, source: str) -> list[Finding]:
    unpinned = []
    first = 0
    for i, l in enumerate(source.splitlines(), 1):
        l2 = l.split("#")[0].strip()
        if l2 and not l2.startswith("-") and not re.search(r"(==|~=|@)", l2):
            unpinned.append(l2)
            first = first or i
    if not unpinned:
        return []
    return [Finding("DEP001", "medium", f"{len(unpinned)} مكتبات بدون تثبيت إصدار", rel, first, ", ".join(unpinned),
                    "ثبّت الإصدارات (مثل fastapi==0.115.6) وافحصها دورياً بـ pip-audit حتى لا يُسحب إصدار مخترق أو معيب تلقائياً.")]


# ======================================================================
def scan_path(root: str | Path) -> list[Finding]:
    root = Path(root).resolve()
    files = [root] if root.is_file() else [p for p in root.rglob("*") if p.is_file() and not (set(p.relative_to(root).parts[:-1]) & SKIP_DIRS)]
    findings: list[Finding] = []
    for p in sorted(files):
        rel = str(p.relative_to(root.parent if root.is_file() else root))
        if p.name == ".env" or p.suffix in {".pem", ".key"}:
            findings.append(Finding("SEC002", "critical", "ملف أسرار موجود داخل المشروع", rel, 1, p.name,
                                    "احذفه من المستودع وسجلّه (git rm --cached) وأضفه إلى .gitignore، وغيّر الأسرار التي فيه."))
        if p.suffix not in {".py", ".php", ".phtml", ".inc", ".txt", ".js", ".json", ".yml", ".yaml", ".env", ""} and p.name != "Dockerfile":
            continue
        try:
            source = p.read_text("utf-8", errors="replace")
        except OSError:
            continue
        lines = source.splitlines()
        findings += scan_secrets(rel, lines)
        if p.suffix == ".py":
            findings += scan_python(rel, source)
        elif p.suffix in {".php", ".phtml", ".inc"}:
            findings += scan_php(rel, source)
        elif p.name == "Dockerfile":
            findings += scan_dockerfile(rel, source)
        elif p.name.startswith("requirements") and p.suffix == ".txt":
            findings += scan_requirements(rel, source)
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.file, f.line))
    return findings


def to_json(findings: list[Finding]) -> str:
    return json.dumps([asdict(f) for f in findings], ensure_ascii=False, indent=2)


def to_markdown(findings: list[Finding], target: str) -> str:
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITY_ORDER}
    out = [f"# تقرير حارس لفحص الثغرات — `{target}`", "",
           "| الخطورة | العدد |", "|---|---|"]
    out += [f"| {SEVERITY_AR[s]} | {counts[s]} |" for s in SEVERITY_ORDER]
    out.append("")
    if not findings:
        out.append("✅ لم يتم العثور على ثغرات معروفة.")
    for n, f in enumerate(findings, 1):
        out += [f"## {n}. [{SEVERITY_AR[f.severity]}] {f.title}",
                f"- **القاعدة:** `{f.rule}`",
                f"- **الموقع:** `{f.file}:{f.line}`"]
        if f.extra.get("chain"):
            out.append(f"- **مسار التدفق:** {f.extra['chain']}")
        out += [f"- **الكود:** `{f.snippet.replace('`', '')}`", f"- **طريقة السد:** {f.fix}", ""]
    return "\n".join(out)
