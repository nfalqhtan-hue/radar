"""Arabic headlines and summaries for vulnerabilities and vendor updates, written from the record's own facts with fixed rules.

No language model is involved. A small local model kept producing broken grammar and, worse, wrong facts in Arabic headlines,
while everything a reader needs is already structured in the record:
  - the kind of flaw     CWE id, else the flaw the description itself names
  - the product          read from the description by radar_pipeline.extract_system
  - what it allows       the effect the description states, else the CVSS impact values
  - how it is reached    CVSS vector (attack vector, privileges, user interaction)
  - affected versions    explicit "before / through X" wording only
A fact that is missing is left out of the sentence; nothing is guessed. The original English text stays one click away.
"""
import re
import explain

UNKNOWN_PRODUCT = "غير محدد"

# ---------------------------------------------------------------- kind of flaw
# Used only when the record has no known CWE: the description names the flaw in plain English.
_TEXT_FLAW = [(re.compile(p, re.I), c) for p, c in [
    (r"\bsql injection\b", "CWE-89"), (r"\bcross[- ]site scripting\b|\bXSS\b", "CWE-79"), (r"\bcross[- ]site request forgery\b|\bCSRF\b", "CWE-352"),
    (r"\bserver[- ]side request forgery\b|\bSSRF\b", "CWE-918"), (r"\bxml external entit|\bXXE\b", "CWE-611"), (r"\bdeseriali[sz]", "CWE-502"),
    (r"\buse[- ]after[- ]free\b|\bUAF\b", "CWE-416"), (r"\bdouble[- ]free\b", "CWE-415"), (r"\btype confusion\b", "CWE-843"),
    (r"\bout[- ]of[- ]bounds? write\b", "CWE-787"), (r"\bout[- ]of[- ]bounds? (?:read|access)\b|\bOOB read\b", "CWE-125"),
    (r"\bheap(?:-based)?[- ]buffer[- ]overflow\b", "CWE-122"), (r"\bstack(?:-based)?[- ]buffer[- ]overflow\b", "CWE-121"), (r"\bbuffer over(?:flow|run)\b", "CWE-120"),
    (r"\binteger overflow\b", "CWE-190"), (r"\binteger underflow\b", "CWE-191"), (r"\bNULL (?:pointer|ptr)|\bnull[- ]ptr[- ]deref", "CWE-476"),
    (r"\buninitiali[sz]ed\b|\buninit-value\b", "CWE-908"), (r"\bmemory leak\b|\bleaks? (?:the )?memory\b", "CWE-401"), (r"\brace condition\b", "CWE-362"),
    (r"\bdeadlock\b", "CWE-833"), (r"\binfinite loop\b", "CWE-835"), (r"\bdivide[- ]by[- ]zero\b|\bdivision by zero\b", "CWE-369"),
    (r"\b(?:path|directory) traversal\b", "CWE-22"), (r"\bOS command injection\b", "CWE-78"), (r"\bcommand injection\b", "CWE-77"), (r"\bcode injection\b", "CWE-94"),
    (r"\barbitrary file upload\b|\bunrestricted (?:file )?upload\b", "CWE-434"), (r"\bopen redirect", "CWE-601"), (r"\bclickjacking\b", "CWE-1021"),
    (r"\bauthentication bypass\b|\bbypass(?:es|ing)? (?:the )?authentication\b", "CWE-287"), (r"\bmissing authori[sz]ation\b", "CWE-862"),
    (r"\bimproper authori[sz]ation\b|\bincorrect authori[sz]ation\b", "CWE-863"), (r"\bimproper access control\b", "CWE-284"),
    (r"\bprivilege escalation\b|\b(?:elevation of|escalate) privileges?\b", "CWE-269"), (r"\bhard-?coded (?:credential|password|key)", "CWE-798"),
    (r"\bdenial[- ]of[- ]service\b", "CWE-400"), (r"\binformation (?:disclosure|exposure|leak)", "CWE-200"), (r"\bmemory corruption\b", "CWE-119"), (r"\bdirectives in dynamically evaluated code\b|\beval injection\b", "CWE-95"), (r"\bXML injection\b", "CWE-91")]]
# Short headline forms where the dictionary name is an explanation rather than a name
_SHORT = {"CWE-639": "الوصول إلى بيانات مستخدمين آخرين", "CWE-306": "وظيفة حساسة متاحة دون تسجيل دخول", "CWE-79": "حقن سكربت (XSS)", "CWE-89": "حقن قاعدة البيانات (SQL)",
          "CWE-22": "تجاوز المسارات", "CWE-120": "فيض في الذاكرة", "CWE-918": "تزوير الطلبات من الخادم (SSRF)", "CWE-352": "تزوير الطلبات (CSRF)",
          "CWE-807": "قرار أمني مبني على مدخل غير موثوق", "CWE-1321": "تلويث النموذج الأساسي", "CWE-362": "حالة تسابق", "CWE-798": "بيانات دخول ثابتة داخل البرنامج"}

def flaw(cwe, text):
    """CWE id of the flaw: from the record, else from the words of the description, else ''."""
    c = explain.first_cwe(cwe)
    if c and c not in explain.BROAD: return c
    t = (text or "")[:1500]
    for rx, k in _TEXT_FLAW:
        if rx.search(t) and k not in explain.BROAD: return k
    if c: return c
    return next((k for rx, k in _TEXT_FLAW if rx.search(t)), "")

_SHORT_NAME = {explain.CWE[c][0]: n for c, n in _SHORT.items()}      # close variants (CWE-23 for CWE-22...) share the short form
def flaw_name(c):
    n = explain.CWE[c][0] if c in explain.CWE else ""
    return _SHORT_NAME.get(n, n)

# ---------------------------------------------------------------- product, in Arabic around its own Latin name
_KERNEL_PART = re.compile(r"has been (?:resolved|fixed): ([\w/ .,+\-]{2,40}?): ")
def product_ar(system, text="", wp=""):
    """'Kadence Blocks' (plugin) -> 'إضافة Kadence Blocks لووردبريس'. '' when the product is unknown."""
    p = (system or "").strip(); t = text or ""
    if not p or p == UNKNOWN_PRODUCT: return ""
    m = re.match(r"(.+?) Multiple Products$", p)                       # CISA's catalog: "Apple Multiple Products"
    if m: return f"عدة منتجات من {m.group(1)}"
    p = re.sub(r"\b(\w+) \1\b", r"\1", p)                              # "Grafana Grafana"
    if t.startswith("In the Linux kernel") or p in ("Linux", "Linux kernel"):
        m = _KERNEL_PART.search(t[:400])
        part = m.group(1).split(":")[0].strip() if m else ""
        return "نواة لينكس" + (f" ({part})" if part else "")
    if wp == "theme": return f"قالب {p} لووردبريس"
    if wp: return f"إضافة {p} لووردبريس"
    if p.startswith("Joomla "): return f"إضافة {p[7:]} لجوملا"
    if p == "Google Chrome": return "متصفح Google Chrome"
    if p == "Mozilla Firefox": return "متصفح Firefox"
    return p

def title(system, cwe, text, wp=""):
    c = flaw(cwe, text); n = flaw_name(c); p = product_ar(system, text, wp)
    if n and p: return f"{n} في {p}"
    if n: return n
    return f"ثغرة أمنية في {p}" if p else "ثغرة أمنية لم يُحدَّد منتجها بعد"

# ---------------------------------------------------------------- what the flaw allows
_NEG = re.compile(r"\b(?:not|no|never|without|cannot|can't|prevent(?:s|ing|ed)?|rather than|instead of|unable to|does not|doesn't)\b[^.;]{0,45}$", re.I)
_EFFECTS = [(k, re.compile(p, re.I)) for k, p in [
    ("run", r"\b(?:remote|arbitrary|malicious|unauthori[sz]ed) code execution\b|\b(?:execut\w+|run(?:ning|s)?|inject\w*) (?:arbitrary|remote|malicious|attacker[- ]controlled|unauthori[sz]ed|their own) (?:\w+ )?(?:code|python|php|javascript code on the server)\b|\bRCE\b|\bexecute code\b"),
    ("cmd", r"\bexecut\w+ (?:arbitrary |unauthori[sz]ed |malicious )?(?:OS |operating system |system |shell )?commands?\b|\barbitrary (?:OS |system |shell |operating system )?commands?\b|\bcode or commands?\b"),
    ("sql", r"\b(?:arbitrary|additional|malicious) SQL\b|\bSQL (?:commands|queries)\b"),
    ("takeover", r"\baccount takeover\b|\btak(?:e|ing) over (?:\w+ ){0,3}accounts?\b|\blog ?in as (?:any|another|other|an? admin)|\bimpersonat\w+"),
    ("auth", r"\bbypass(?:es|ing)? (?:the )?(?:\w+ )?authentication\b|\bauthentication bypass\b"),
    ("priv", r"\b(?:escalat\w+|elevat\w+|gain\w*) (?:their |of |to )?(?:\w+ ){0,3}(?:privileges?|admin\w*|root)\b|\bprivilege escalation\b"),
    ("upload", r"\bupload (?:of )?(?:arbitrary|malicious|dangerous|executable|php) files?\b|\barbitrary file upload\b"),
    ("write", r"\b(?:write|writes|overwrit\w+|creat\w+|modify) (?:to )?(?:arbitrary|any) files?\b|\barbitrary file (?:write|overwrite)\b"),
    ("delete", r"\bdelet\w+ (?:arbitrary|any) files?\b|\barbitrary file deletion\b"),
    ("read", r"\bread(?:ing)? (?:arbitrary|any|local|sensitive) files?\b|\barbitrary file (?:read|download|disclosure)\b|\bdownload arbitrary files?\b"),
    ("script", r"\b(?:arbitrary|malicious) (?:web )?(?:scripts?|javascript|html)\b|\bcross[- ]site scripting\b"),
    ("requests", r"\b(?:make|send|issue|trigger) (?:arbitrary |unauthori[sz]ed )?(?:outbound |HTTP |web |server-side )?requests? (?:to|from)\b|\bserver[- ]side request forgery\b"),
    ("info", r"\b(?:disclos\w+|expos\w+|leak\w*|obtain\w*|read\w*|access\w*|steal\w*|view\w*) (?:of )?(?:\w+ ){0,3}(?:sensitive|confidential|private|personal|credentials?|passwords?|tokens?|secrets?|information|memory contents)\b"),
    ("dos", r"\bdenial[- ]of[- ]service\b|\bDoS\b|\bcrash(?:es|ing)?\b|\bmemory exhaustion\b|\bexhaust\w*\b|\bkernel panic\b|\bhang\b|\bunresponsive\b")]]
EFFECT_AR = {"run": "تشغيل شيفرة خبيثة على الجهاز", "cmd": "تنفيذ أوامر على النظام", "sql": "تنفيذ أوامر على قاعدة البيانات", "takeover": "انتحال مستخدم آخر أو الاستيلاء على حسابه",
             "auth": "تجاوز تسجيل الدخول", "priv": "رفع صلاحياته على النظام", "upload": "رفع ملفات خطرة", "write": "الكتابة في ملفات النظام", "delete": "حذف ملفات من الخادم",
             "read": "قراءة ملفات من الخادم", "script": "تشغيل سكربت في متصفح من يفتح الصفحة", "requests": "دفع الخادم إلى إرسال طلبات نيابة عنه",
             "info": "الاطلاع على معلومات حساسة", "dos": "تعطيل الخدمة"}
# what each kind of flaw obviously repeats, so the sentence does not say the headline twice
_REDUNDANT = {"CWE-287": {"auth"}, "CWE-288": {"auth"}, "CWE-269": {"priv"}, "CWE-434": {"upload"}, "CWE-918": {"requests"}, "CWE-200": {"info"}}

def effects(text, cwe=""):
    """Effects the description itself states, strongest first (at most two)."""
    t = (text or "")[:2500]; out = []
    for k, rx in _EFFECTS:
        for m in rx.finditer(t):
            if _NEG.search(t[max(0, m.start() - 60):m.start()]): continue
            out.append(k); break
    if cwe in ("CWE-79", "CWE-80") and "run" in out and not re.search(r"remote code execution|\bRCE\b", t, re.I): out.remove("run")   # "execute arbitrary code in the browser"
    if "run" in out and "cmd" in out: out.remove("cmd")
    if "script" in out and cwe not in ("CWE-79", "CWE-80", "CWE-83", "CWE-87", "") : out.remove("script")
    drop = _REDUNDANT.get(cwe, set())
    return ([k for k in out if k not in drop] or out)[:2]

def _impact(v):
    """Effect phrases from the CVSS impact values when the text states none."""
    hi = lambda k: v.get(k) in ("H", "C"); lo = lambda k: v.get(k) == "L"
    c, i, a = (v.get("C") or v.get("VC"), v.get("I") or v.get("VI"), v.get("A") or v.get("VA"))
    v = dict(C=c, I=i, A=a)
    if hi("C") and hi("I"): return ["الاطلاع على البيانات وتعديلها"] + (["تعطيل الخدمة"] if hi("A") else [])
    out = []
    if hi("C"): out.append("الاطلاع على بيانات محمية")
    if hi("I"): out.append("تعديل البيانات")
    if hi("A"): out.append("تعطيل الخدمة")
    if out: return out[:2]
    if lo("C") and lo("I"): return ["الاطلاع على جزء من البيانات أو تعديله"]
    if lo("C"): out.append("الاطلاع على جزء من البيانات")
    if lo("I"): out.append("تعديل جزء من البيانات")
    if lo("A") and not out: out.append("إبطاء الخدمة")
    return out[:2]

def _join(parts):
    return parts[0] if len(parts) == 1 else "، ".join(parts[:-1]) + " أو " + parts[-1] if parts else ""

_ROLES = {"subscriber": "مشترك", "contributor": "مساهم", "author": "كاتب", "editor": "محرر", "shop manager": "مدير المتجر", "administrator": "مدير", "admin": "مدير"}
_ROLE = re.compile(r"\b(?:role as low as|with (?:the|an?)|minimum role of|role of|at least) (subscriber|contributor|author|editor|shop manager|administrator|admin)(?:[- ]level| role|\b)"
                   r"|\b(subscriber|contributor|author|editor|shop manager|administrator)(?:-level| role| level)? (?:access )?and above", re.I)
# flaws that only work on someone who opens a page: "needs user interaction" would say the same thing twice
_UI_IMPLIED = {"CWE-79", "CWE-80", "CWE-83", "CWE-87", "CWE-352", "CWE-601", "CWE-1021"}

def who(vector, text="", wp="", cwe=""):
    """(subject, tail): who can use the flaw and what else it needs, from the CVSS vector. ('المهاجم', '') without one."""
    v = explain._vec(vector); av, pr, ui = v.get("AV"), v.get("PR"), v.get("UI")
    act = "، إذا تفاعل معه المستخدم كأن يفتح رابطاً أو ملفاً" if ui in ("R", "P", "A") and cwe not in _UI_IMPLIED else ""
    m = _ROLE.search(text or "") if wp and pr in ("L", "H", None) else None
    if m and av in ("N", None): return f"مستخدم بدور «{_ROLES[(m.group(1) or m.group(2)).lower()]}» أو أعلى", act
    if av == "N":
        if pr == "L": return "مستخدم بحساب عادي", " عن بُعد" + act
        if pr == "H": return "مستخدم بصلاحيات عالية", " عن بُعد" + act
        return "مهاجم عن بُعد" + ("، دون تسجيل دخول،" if pr == "N" else ""), act
    if av == "A": return "مهاجم على الشبكة نفسها" + ("، دون تسجيل دخول،" if pr == "N" else ""), act
    if av == "L" and act and pr == "N": return "المهاجم", "، إذا دفع المستخدم إلى إجراء على جهازه كفتح ملف ضار"
    if av == "L": return "من لديه وصول إلى الجهاز" + ("، بصلاحيات عالية،" if pr == "H" else ""), act
    if av == "P": return "من يصل إلى الجهاز باليد", act
    return "المهاجم", act

# ---------------------------------------------------------------- affected versions (explicit wording only)
_V = r"v?(\d+(?:\.\d+)+(?:[\-_][A-Za-z0-9.]+|[a-z]\d*)?)"
_VER_FORMS = [("before", re.compile(r"\b(?:before|prior to)(?: versions?)? " + _V, re.I)),
              ("upto", re.compile(r"\b(?:through|up to(?:,? and including,?)?)(?: versions?)? " + _V, re.I)),
              ("upto", re.compile(r"\b" + _V + r" and (?:earlier|below|prior|older)\b", re.I))]
_VER_WORDS = {"versions", "version", "releases", "release", "firmware", "plugin", "theme", "extension", "module", "component", "library", "package", "app", "apps", "server", "client", "driver"}
_VER_LINK = {"in", "affects", "affected", "affect", "all", "the", "of", "for", "to", "and", "or", "from", "is", "are", "wordpress", "lines", "lite", "premium", "pro", "free", "enterprise", "software",
             "windows", "mac", "linux", "android", "ios", "macos", "unix", "perl", "python", "desktop", "users", "including", "on"}
def _about_product(before, product):
    """False when the words right before "before 2.12" name something else ("libxml versions before 2.12" in a report about Iconify)."""
    w = [x.strip("(),:;'\"*") for x in before.split()[-6:]]
    while w and (w[-1].lower() in _VER_WORDS or not w[-1]): w.pop()
    if not w or before.rstrip().endswith((".", ":", ";", ",")): return True
    x = w[-1]
    if x.lower() in _VER_LINK or re.match(r"v?\d", x) or x.lower() in ("n/a", "x"): return True
    return x.lower() in {y.lower().strip("()") for y in re.split(r"[\s/]+", product or "")}

def versions(text, product=""):
    """(phrase, target): 'تشمل الإصدارات الأقدم من 6.4.0', '6.4.0'. ('', '') when the text gives no clear limit or too many."""
    t = text or ""
    if t.startswith("In the Linux kernel"): return "", ""
    found = {"before": [], "upto": []}
    for k, rx in _VER_FORMS:
        for m in rx.finditer(t):
            x = m.group(1).rstrip(".")
            if x not in found[k] and _about_product(t[max(0, m.start() - 60):m.start()], product): found[k].append(x)
    b, u = found["before"], [x for x in found["upto"] if x not in found["before"]]
    if len(b) + len(u) > 3 or not (b or u): return "", ""
    ar = lambda xs: xs[0] if len(xs) == 1 else "، و".join(xs)
    s = "تشمل الإصدارات " + " و".join(([f"الأقدم من {ar(b)}"] if b else []) + ([f"حتى {ar(u)}"] if u else []))
    if len(b) + len(u) > 1: s += " بحسب الفرع"
    return s, (b[0] if len(b) == 1 and not u else "")

def summary(r, wp="", fix="", fix_info=None):
    """One or two sentences for a vulnerability row (system, cwe, text, vector, kev, kev_ransom)."""
    text = r.get("text") or ""; c = flaw(r.get("cwe"), text); fi = fix_info or {}
    eff = [EFFECT_AR[k] for k in effects(text, c)] or _impact(explain._vec(r.get("vector")))
    s = []
    subj, tail = who(r.get("vector"), text, wp, c)
    if eff: s.append(f"قد يتمكن {subj} من {_join(eff)}{tail}")
    elif c: s.append(explain.CWE[c][1].rstrip("."))
    if r.get("kev"):
        s.append("ثبت استغلالها في هجمات حقيقية بحسب CISA" + ("، ومنها هجمات فدية" if r.get("kev_ransom") == "Known" else ""))
    ph, target = versions(text, r.get("system") or "")
    if fix == "fixed" and fi.get("fixed"): s.append(f"صدر إصلاحها في الإصدار {fi['fixed']}")
    elif ph: s.append(ph + (f"، فحدّث إلى {target} أو أحدث" if target else ""))
    if text.startswith("In the Linux kernel"): s.append("أصلح المطورون هذا الخلل في النواة، ويصلك الإصلاح مع تحديث نظامك")
    if not s: return "لا تتوفر في السجل تفاصيل تكفي لتلخيصها بدقة، والوصف الأصلي هو المرجع."
    return ". ".join(s) + "."

# ---------------------------------------------------------------- vendor updates
_CISCO_SHORT = [(re.compile(r"Secure Firewall Adaptive Security Appliance(?: \(ASA\))?"), "ASA"), (re.compile(r"Secure Firewall Threat Defense(?: \(FTD\))?"), "FTD"),
                (re.compile(r"\s+Software\b"), ""), (re.compile(r"^Cisco Cisco "), "Cisco "), (re.compile(r"\s+and\s+"), " و")]
_VENDOR_FLAW = [(re.compile(p, re.I), n) for p, n in [
    (r"remote code execution|arbitrary code execution|\bRCE\b", "تشغيل شيفرة عن بُعد"), (r"authorization bypass", "تجاوز الصلاحيات"), (r"OS command injection", "حقن أوامر نظام التشغيل"), (r"command injection", "حقن أوامر"),
    (r"code injection", "حقن شيفرة برمجية"), (r"SQL injection", "حقن قاعدة البيانات (SQL)"), (r"XML external entity(?: injection)?|\bXXE\b", "كيانات XML خارجية (XXE)"),
    (r"(?:stored |reflected |dom-based )?(?:cross-site scripting|\bXSS\b)", "حقن سكربت (XSS)"), (r"cross-site request forgery|\bCSRF\b", "تزوير الطلبات (CSRF)"),
    (r"server-side request forgery|\bSSRF\b", "تزوير الطلبات من الخادم (SSRF)"), (r"secure boot bypass", "تجاوز الإقلاع الآمن"),
    (r"(?:password )?authentication bypass", "تجاوز تسجيل الدخول"), (r"improper authentication", "خلل في التحقق من الهوية"), (r"privilege escalation", "رفع الصلاحيات"),
    (r"denial of service|resource exhaustion", "تعطيل الخدمة"), (r"path traversal|path confusion|limitation of a pathname", "تجاوز المسارات"),
    (r"information disclosure|sensitive information", "تسريب معلومات"), (r"out[- ]of[- ]bounds?[- ]write", "الكتابة خارج حدود الذاكرة"), (r"out[- ]of[- ]bounds?[- ]read", "القراءة خارج حدود الذاكرة"),
    (r"buffer overflow", "فيض في الذاكرة"), (r"arbitrary file (?:write|upload|overwrite)", "كتابة ملفات غير مصرح بها"), (r"arbitrary file (?:read|download)", "قراءة ملفات غير مصرح بها"),
    (r"improper access control", "ضعف في ضبط الوصول"), (r"input validation", "تحقق ناقص من المدخلات"), (r"password recovery", "استعادة كلمة مرور ضعيفة"),
    (r"race condition|improper synchronization", "حالة تسابق"), (r"session hijacking", "الاستيلاء على الجلسة"), (r"release of memory", "تسرّب في الذاكرة")]]
_FORTI = re.compile(r"\bForti[A-Z][A-Za-z]+(?: (?:Cloud|PaaS|Portal|Agent))?")
_OS_PART = [("LTS", "الدعم طويل الأمد لنظام ChromeOS"), ("Long Term", "الدعم طويل الأمد لنظام ChromeOS"), ("ChromeOS", "نظام ChromeOS"), ("Android", "أندرويد"), ("iOS", "آيفون وآيباد")]
_MONTHS = {m: a for m, a in zip(explain.EN_MONTHS, explain.AR_MONTHS)}

CVE_CAP = 40      # parse_update keeps at most 40 CVE ids per bulletin, so 40 means "40 or more"
def n_flaws(n):
    if n >= CVE_CAP: return f"{CVE_CAP} ثغرة أو أكثر"
    return "ثغرة واحدة" if n == 1 else "ثغرتين" if n == 2 else f"{n} ثغرات" if n <= 10 else f"{n} ثغرة"

def split_versions(v):
    """Chrome writes '159.0.8154.112/.113': spelled out, because a slash and a leading dot are reordered in right-to-left text."""
    m = re.match(r"^(\d+(?:\.\d+)*)\.(\d+)/\.?(\d+)$", v or "")
    return f"{m.group(1)}.{m.group(2)} أو {m.group(1)}.{m.group(3)}" if m else (v or "")

def _vendor_flaw(title_en, text):
    for t in (title_en or "", (text or "")[:500]):
        for rx, n in _VENDOR_FLAW:
            if rx.search(t): return n
        m = re.search(r"\bCWE-\d+", t)
        if m and explain.first_cwe(m.group(0)): return flaw_name(m.group(0))
    return ""

def update_product(u):
    """The product a bulletin is about, cleaned of the flaw wording around it ('' when the bulletin names none)."""
    v, p, t = u.get("system") or "", u.get("product") or "", u.get("title") or ""
    if v == "Cisco":
        if "Advance Notification" in t or t.startswith("Cisco Informational"): return ""
        m = re.match(r"(?:Vulnerabilit(?:y|ies) in )?(.+?)(?: Vulnerabilit(?:y|ies))? Affecting Cisco", t)
        if m: return m.group(1).replace(" and ", " و")
        m = re.search(r"\b(?:feature|interface|engine|parser|server|component|API|service|implementation|module|subsystem)s? of (Cisco [^.,;]+?) could allow", (u.get("text") or "")[:400])
        p = m.group(1) if m and len(m.group(1)) < 130 else p
        for rx, _ in _VENDOR_FLAW: p = rx.sub("", p)
        p = re.sub(r"\b(?:Remote Code|Configuration Restriction|Multiple|Out-of-Band Blind|Security Hardening Release.*)\b.*$", "", p)
        for rx, x in _CISCO_SHORT: p = rx.sub(x, p)
        p = re.sub(r"\s+", " ", p.replace("Cisco ASA وCisco FTD", "Cisco ASA وFTD").replace("وCisco ", "و")).strip()
        return re.sub(r"\s*\([^)]*$", "", p[:70]).strip(" ،,و") if len(p) > 70 else p
    if v == "Fortinet":
        ps = list(dict.fromkeys(x.replace("FortiMai", "FortiMail").replace("FortiMaill", "FortiMail") for x in _FORTI.findall((u.get("text") or "")[:400])))
        return " و".join([x for x in ps if not any(x != y and x.startswith(y + " ") for y in ps)][:3])
    return p

def update_title(u):
    v, t = u.get("system") or "", u.get("title") or ""
    p = update_product(u); ut = u.get("utype")
    if v in ("Ubuntu", "Debian"):
        if re.match(r"linux\b", p, re.I):
            m = re.search(r"\(([^)]+)\)", p); what = "لنواة لينكس" + (f" ({m.group(1)})" if m else "")
        else: what = f"لحزمة {p}" if p else ""
        kind = "تصحيح لتحديث سابق" if re.search(r"\bregressions?$", t) else "تحديث أمني"
        return " ".join(x for x in (kind, what, f"في {v}") if x)
    if v == "Google Chrome":
        os_ = next((a for k, a in _OS_PART if k in t), "")
        ch = "الإصدار المستقر الموسّع من متصفح Chrome" if "Extended Stable" in t else "الإصدار المبكر من متصفح Chrome" if "Early Stable" in t else "متصفح Chrome"
        return f"{'تحديث أمني' if ut == 'patch' else 'تحديث جديد'} ل{ch[1:] if ch.startswith('ال') else ch}" + (f" على {os_}" if os_ else " على الكمبيوتر")
    if v == "Cisco":
        m = re.search(r"Advance Notification for Publication of (\w+) (\d+), (\d{4})", t)
        if m: return f"إشعار مسبق: نشرات أمنية من Cisco في {m.group(2)} {_MONTHS.get(m.group(1), m.group(1))} {m.group(3)}"
        if t.startswith("Cisco Informational"): return "تنبيه إعلامي من Cisco" + (" عن شهادات رقمية فقدت الثقة" if re.search(r"Certificate", t) else "")
        if "Security Hardening Release" in t: return f"إصدار لتعزيز الحماية في {p or 'منتجات Cisco'}"
        if "Affecting Cisco" in t: return f"ثغرات في {p} تؤثر على منتجات Cisco" if re.search(r"Vulnerabilities", t) else f"ثغرة في {p} تؤثر على منتجات Cisco"
        n = _vendor_flaw(t, u.get("text"))
        return f"{n or ('ثغرات أمنية' if 'Vulnerabilities' in t else 'ثغرة أمنية')} في {p or 'منتجات Cisco'}"
    if v == "Fortinet":
        m = re.match(r"([A-Z][\w .]+?) [Vv]ulnerabilit(y|ies)\b", t)      # third-party software inside their products: "NGINX vulnerabilities"
        if m and not p and not _vendor_flaw(m.group(1), ""): return f"{'ثغرة' if m.group(2) == 'y' else 'ثغرات'} في {m.group(1)} تؤثر على منتجات Fortinet"
        return f"{_vendor_flaw(t, u.get('text')) or 'ثغرة أمنية'} في {p or 'منتجات Fortinet'}"
    if v == "Oracle":
        m = re.search(r"- (\w+) (\d{4})", t)
        return "تحديث Oracle الأمني الدوري" + (f" لشهر {_MONTHS.get(m.group(1), m.group(1))} {m.group(2)}" if m else "")
    return f"تحديث من {v}" + (f": {p}" if p else "")

def update_summary(u):
    v, t, text = u.get("system") or "", u.get("title") or "", u.get("text") or ""
    n = len([c for c in (u.get("cves") or "").split(",") if c]); fixes = u.get("utype") != "advisory"
    if "Advance Notification" in t:
        return "تعلن Cisco في هذا الموعد نشرات أمنية مع الإصدارات المصححة. إن كنت تدير أجهزة منها فجهّز وقتاً للتحديث."
    s = []
    eff = _join([EFFECT_AR[k].replace("صلاحياته", "الصلاحيات").replace("نيابة عنه", "نيابة عن المهاجم") for k in effects(text) if k != "script"])
    verb = "يعالج التحديث" if fixes else "تتناول النشرة"
    many = n != 1 and (n or re.search(r"\b(?:vulnerabilities|Vulnerabilities|issues|Multiple)\b", t + " " + text[:80]))
    if n:
        s.append(f"{verb} {n_flaws(n)}" + (f" {'قد تؤديان' if n == 2 else 'قد تؤدي'} إلى {eff}" if eff else ""))
    elif u.get("utype") == "release": s.append("تحديث دوري لم تذكر الشركة فيه ثغرات أمنية")
    elif eff: s.append(f"{verb} {'ثغرات' if many else 'ثغرة'} قد تؤدي إلى {eff}")
    elif fixes: s.append(f"يتضمن إصلاحات أمنية، وتفاصيلها في نشرة {v}")
    if u.get("vendor_flag") == "exploited": s.append("تذكر الشركة أن ثغرة واحدة على الأقل مستغلة فعلياً")
    if u.get("fixed_ver"): s.append(f"{'الإصدار الجديد' if u.get('utype') == 'release' else 'الإصدار المصحح'}: {split_versions(u['fixed_ver'])}")
    if u.get("affected_ver"):
        if v == "Ubuntu":
            xs = sorted({x for x in re.findall(r"\d\d\.\d\d", u["affected_ver"])}, key=float)
            s.append(f"يشمل عدة إصدارات من Ubuntu بين {xs[0]} و{xs[-1]}" if len(xs) > 3 else f"يشمل Ubuntu {' و'.join(xs)}" if xs else f"يشمل {u['affected_ver']}")
        else: s.append(f"الإصدارات المتأثرة: {u['affected_ver']}")
    tip = {"Ubuntu": "حدّث الحزمة من مدير التحديثات في نظامك", "Debian": "حدّث الحزمة من مدير الحزم في نظامك",
           "Google Chrome": "يصل التحديث تلقائياً، ويكتمل بعد إعادة تشغيل المتصفح"}.get(v, "راجع النشرة لمعرفة الإصدار المناسب لجهازك")
    if not s: return f"نشرة إعلامية من {v}. افتحها لمعرفة ما إذا كانت أجهزتك معنية بها."
    s.append(tip)
    return ". ".join(s) + "."
