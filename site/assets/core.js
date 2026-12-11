/* رادار التقنية: الكود المشترك بين الصفحات (اللغة، تحميل البيانات، الأدوات، الوضع الليلي، حالة التحديث، نافذة التفاصيل) */
(function () {
  "use strict";
  var R = window.Radar = {};

  // ---------- اللغة: العربية افتراضياً، والاختيار يُحفظ في المتصفح فيبقى عند التنقل بين الصفحات (ويقبل ?lang=en للمشاركة)
  var qLang = null;
  try { qLang = new URLSearchParams(location.search).get("lang"); } catch (e) {}
  R.store = function (k, v) { try { if (v === undefined) return localStorage.getItem(k); localStorage.setItem(k, v); } catch (e) { return null; } };
  if (qLang === "en" || qLang === "ar") R.store("radar-lang", qLang);
  R.lang = (qLang || R.store("radar-lang")) === "en" ? "en" : "ar";
  R.en = R.lang === "en";
  document.documentElement.lang = R.lang; document.documentElement.dir = R.en ? "ltr" : "rtl";
  // النص باللغتين في مكان استخدامه: L("حرجة", "Critical")
  R.L = function (ar, en) { return R.en ? en : ar; };
  var L = R.L;

  R.TYPES = R.en
    ? { vul: "Vulnerability", upd: "Security updates", sec: "Security news", gen: "Tech news", ai: "AI", fix: "Fixed issue", os: "Operating systems", dev: "Devices & phones" }
    : { vul: "ثغرة", upd: "تحديثات أمنية", sec: "أخبار أمنية", gen: "أخبار تقنية", ai: "ذكاء اصطناعي", fix: "مشكلة محلولة", os: "أنظمة التشغيل", dev: "أجهزة وجوالات" };
  R.TYPE_ORDER = ["vul", "upd", "sec", "gen", "ai", "fix", "os", "dev"];
  // [CTI] pillar 3: kinds of vendor update, kept apart from vulnerability disclosures
  R.UTYPE = R.en ? { patch: "Security patch", advisory: "Security advisory", release: "General update" }
    : { patch: "تحديث أمني", advisory: "نشرة أمنية", release: "تحديث عام" };
  R.SEV = R.en
    ? { critical: "Critical", high: "High", medium: "Medium", low: "Low", unknown: "Not scored yet" }
    : { critical: "حرجة", high: "عالية", medium: "متوسطة", low: "منخفضة", unknown: "غير مقيّمة بعد" };
  R.SEV_ORDER = ["critical", "high", "medium", "low", "unknown"];
  R.RADAR_SEV = { critical: "#FF6B66", high: "#FF9F4D", medium: "#E8C547", low: "#5FCB8D", unknown: "#A3ADBF" };
  R.SOURCES = { "feeds.feedburner.com": "The Hacker News", "feeds.arstechnica.com": "Ars Technica", "www.theverge.com": "The Verge",
    "techcrunch.com": "TechCrunch", "www.bleepingcomputer.com": "BleepingComputer",
    "chromereleases.googleblog.com": "Chrome Releases", "ubuntu.com": "Ubuntu Security Notices", "lists.debian.org": "Debian Security",
    "sec.cloudapps.cisco.com": "Cisco PSIRT", "fortiguard.fortinet.com": "Fortinet PSIRT", "www.oracle.com": "Oracle Security Alerts" };
  R.ADVICE = L("حدّث النظام أو البرنامج المتأثر إلى أحدث إصدار من المصدر الرسمي، وراجع نشرة الشركة لتفاصيل الإصلاح.",
    "Update the affected system or software to the latest version from the official source, and check the vendor advisory for fix details.");
  R.UNSPEC = "غير محدد";
  R.sysName = function (s) { return s && s !== R.UNSPEC ? s : L("غير محدد", "Unspecified"); };

  var loc = R.en ? "en-US" : "ar-SA-u-nu-latn-ca-gregory";
  R.nf = new Intl.NumberFormat(R.en ? "en-US" : "ar-SA-u-nu-latn");
  R.dayF = new Intl.DateTimeFormat(loc, { weekday: "long", day: "numeric", month: "long" });
  R.dateF = new Intl.DateTimeFormat(loc, { day: "numeric", month: "long", year: "numeric" });
  R.timeF = new Intl.DateTimeFormat(loc, { hour: "numeric", minute: "2-digit" });
  R.reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
  R.comma = L("، ", ", ");

  R.$ = function (id) { return document.getElementById(id); };
  R.el = function (tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  R.svg = function (tag, attrs) { var e = document.createElementNS("http://www.w3.org/2000/svg", tag); for (var k in attrs) e.setAttribute(k, attrs[k]); return e; };
  // روابط المصادر تمر على هذا الفحص: http/https فقط (يمنع javascript: وغيرها)
  R.safeUrl = function (u) { try { var x = new URL(u); return /^https?:$/.test(x.protocol) ? x.href : null; } catch (e) { return null; } };
  R.link = function (a, url) { a.href = url; a.target = "_blank"; a.rel = "noopener noreferrer"; return a; };
  // [QA] The browser's own page-change animation (@view-transition) rejects its promises when another navigation
  // interrupts it; nothing needs handling, so the rejections are absorbed instead of logged as uncaught errors.
  function quietVT(e) { var t = e && e.viewTransition; if (t) [t.ready, t.finished, t.updateCallbackDone].forEach(function (p) { if (p) p.catch(function () {}); }); }
  window.addEventListener("pagereveal", quietVT); window.addEventListener("pageswap", quietVT);
  // [UX] Share a link: the system share sheet where there is one (phones), otherwise copy it; the button says what happened
  R.share = function (url, title, btn) {
    var orig = btn && btn.textContent;
    function say(t) { if (!btn) return; btn.textContent = t; setTimeout(function () { btn.textContent = orig; }, 2500); }
    if (navigator.share && matchMedia("(pointer: coarse)").matches) {
      navigator.share({ title: title, url: url }).catch(function () {});
      return;
    }
    (navigator.clipboard ? navigator.clipboard.writeText(url) : Promise.reject()).then(function () { say(L("نُسخ الرابط", "Link copied")); },
      function () { say(L("انسخه من شريط العنوان", "Copy it from the address bar")); });
  };
  R.srcName = function (s) { return R.SOURCES[s] || String(s || "").replace(/^www\./, ""); };
  R.sevOf = function (it) { return it.type === "vul" ? (it.severity || "unknown") : null; };
  R.isCrit = function (it) { return it.type === "vul" && (it.severity === "critical" || it.kev); };
  R.rank = function (it) {
    var s = R.sevOf(it);
    return (it.kev ? 100 : 0) + (s ? (5 - R.SEV_ORDER.indexOf(s)) * 10 + (it.score || 0) : 0);
  };
  // ---------- [CTI] Risk score (0-100) computed by the pipeline from CVSS, CISA KEV, public-exploit evidence, age/exposure, patch.
  // It is a priority for action, separate from CVSS severity. Labels say «خطر» so they never read as the CVSS rating.
  R.RISK = R.en
    ? { critical: "Critical risk", high: "High risk", medium: "Medium risk", low: "Low risk", unknown: "Not enough data" }
    : { critical: "خطر حرج", high: "خطر عالٍ", medium: "خطر متوسط", low: "خطر منخفض", unknown: "بيانات غير كافية" };
  R.RISK_ORDER = ["critical", "high", "medium", "low", "unknown"];
  R.riskRank = function (it) { return it.risk != null ? it.risk + (it.kev ? 0.5 : 0) : -1; };
  R.riskBadge = function (it) {
    var lv = it.riskLevel || "unknown", b = R.el("span", "risk-b");
    b.style.setProperty("--c", "var(--s-" + lv + ")");
    var m = R.el("i"); m.setAttribute("aria-hidden", "true"); m.style.setProperty("--p", (it.risk != null ? it.risk : 0) + "%"); b.appendChild(m);
    b.appendChild(R.el("span", null, it.risk != null ? L("خطر ", "Risk ") + it.risk : R.RISK.unknown));
    b.title = (it.risk != null ? R.RISK[lv] + L(": ", ": ") + it.risk + L(" من 100", "/100") : L("لا درجة CVSS ولا إدراج في قائمة CISA بعد", "No CVSS score and no CISA listing yet"))
      + L(". أولوية التصرف، وتختلف عن خطورة CVSS.", ". Priority for action, separate from CVSS severity.");
    return b;
  };
  // ---------- [UX] Exploitation and remediation: two separate facts computed by the pipeline from specific evidence.
  // [label, short label for cards, css tone]
  R.EXPL = R.en
    ? { confirmed: ["Known exploited", "Exploited", "crit"], poc: ["Public proof of concept", "Public PoC", "bad"], none: ["No reliable report of exploitation", "No exploitation reported", "mute"], unknown: ["Exploitation unknown", "Exploitation unknown", "mute"] }
    : { confirmed: ["ثبت استغلالها", "ثبت استغلالها", "crit"], poc: ["يوجد إثبات مفهوم علني", "إثبات مفهوم علني", "bad"], none: ["لا توجد إفادة موثوقة بالاستغلال", "لا إفادة بالاستغلال", "mute"], unknown: ["غير معروف", "الاستغلال غير معروف", "mute"] };
  R.FIX = R.en
    ? { fixed: ["A fix has been released", "Fix released", "good"], workaround: ["A workaround is available", "Workaround", "warn"], no_fix: ["No fix released yet", "No fix yet", "bad"], unknown: ["Fix status unknown", "Fix unknown", "mute"] }
    : { fixed: ["صدر تحديث لإصلاح الثغرة", "صدر إصلاح", "good"], workaround: ["يتوفر حل مؤقت", "حل مؤقت", "warn"], no_fix: ["لم يصدر إصلاح بعد", "لا إصلاح بعد", "bad"], unknown: ["حالة الإصلاح غير معروفة", "الإصلاح غير معروف", "mute"] };
  R.EXPL_NOTE = L("بحسب المصادر التي يجمعها الرادار (قائمة CISA للثغرات المستغلة). غياب الثغرة عن القائمة لا يعني أنها غير مستغلة.",
    "Per the sources the radar collects (CISA's Known Exploited list). Absence from the list does not mean it is not exploited.");
  R.statusPill = function (kind, it, short) {
    var map = kind === "expl" ? R.EXPL : R.FIX, v = map[it[kind]] || map.unknown;
    var p = R.el("span", "st st-" + v[2], short ? v[1] : v[0]);
    if (short) p.title = v[0];
    return p;
  };

  // ---------- [UX] Personal marks kept in this browser only (no account): saved items and "I updated this product"
  R.marks = function (key) {
    var name = "radar-" + key, set = {};
    try { (JSON.parse(R.store(name) || "[]") || []).forEach(function (id) { if (typeof id === "string") set[id] = 1; }); } catch (e) {}
    return {
      has: function (id) { return !!set[id]; },
      count: function () { return Object.keys(set).length; },
      toggle: function (id) {
        if (set[id]) delete set[id]; else set[id] = 1;
        R.store(name, JSON.stringify(Object.keys(set).slice(-500)));
        document.dispatchEvent(new CustomEvent("radar-marks", { detail: { key: key, id: id } }));
        return !!set[id];
      }
    };
  };
  R.saved = R.marks("saved");
  // [UX] explanation level: "simple" (default) or "tech"; parts marked data-layer show only on their level
  R.level = function (v) {
    if (v === "simple" || v === "tech") { R.store("radar-level", v); document.querySelectorAll("[data-level-toggle]").forEach(function (t) { R.applyLevel(t.closest("article, main, body") || document); }); }
    return R.store("radar-level") === "tech" ? "tech" : "simple";
  };
  R.applyLevel = function (root) {
    var lv = R.level();
    root.querySelectorAll("[data-layer]").forEach(function (e) { e.hidden = e.dataset.layer !== lv; });
    root.querySelectorAll("[data-level-toggle] button").forEach(function (b) { b.setAttribute("aria-pressed", String(b.dataset.level === lv)); });
  };
  R.levelToggle = function () {
    var g = R.el("div", "lvl"); g.setAttribute("role", "group"); g.setAttribute("aria-label", L("مستوى الشرح", "Explanation level")); g.dataset.levelToggle = "";
    [["simple", L("مبسّط", "Simple")], ["tech", L("تقني", "Technical")]].forEach(function (x) {
      var b = R.el("button", null, x[1]); b.type = "button"; b.dataset.level = x[0]; g.appendChild(b);
    });
    return g;
  };
  document.addEventListener("click", function (e) {
    var b = e.target.closest && e.target.closest("[data-level-toggle] button"); if (!b) return;
    R.level(b.dataset.level);
  });
  R.recent = {
    list: function () { try { var a = JSON.parse(R.store("radar-recent") || "[]"); return Array.isArray(a) ? a.filter(function (x) { return x && typeof x.id === "string"; }) : []; } catch (e) { return []; } },
    has: function (id) { return R.recent.list().some(function (x) { return x.id === id; }); },
    add: function (id, title) {
      var a = R.recent.list().filter(function (x) { return x.id !== id; });
      a.unshift({ id: id, title: String(title || id).slice(0, 160), at: Date.now() });
      R.store("radar-recent", JSON.stringify(a.slice(0, 20)));
    },
    clear: function () { R.store("radar-recent", "[]"); document.dispatchEvent(new CustomEvent("radar-marks", { detail: { key: "recent" } })); }
  };
  R.patched = R.marks("patched");
  R.saveBtn = function (it) {
    var b = R.el("button", "save-btn"); b.type = "button";
    function paint() {
      var on = R.saved.has(it.id);
      b.setAttribute("aria-pressed", String(on));
      b.setAttribute("aria-label", on ? L("إزالة من المحفوظات", "Remove from saved") : L("حفظ للرجوع إليه لاحقاً", "Save for later"));
      b.title = b.getAttribute("aria-label");
    }
    var s = b.appendChild(R.svg("svg", { width: 18, height: 18, viewBox: "0 0 24 24", "aria-hidden": "true" }));
    s.appendChild(R.svg("path", { d: "M6 3.5h12a1 1 0 0 1 1 1V21l-7-4.6L5 21V4.5a1 1 0 0 1 1-1Z", "stroke-width": 1.8, "stroke-linejoin": "round" }));
    b.onclick = function (e) { e.stopPropagation(); R.saved.toggle(it.id); paint(); };
    paint();
    return b;
  };

  // العنوان يصل بصيغة «CVE-2026-1234: وصف»، فنفصل الرقم عن الوصف للعرض
  R.splitCve = function (it) {
    var m = /^(CVE-\d{4}-\d{4,})\s*:\s*(.*)$/.exec(it.title || "");
    if (!m) return { id: null, rest: it.title, raw: it.title };
    // عنوان ثغرات NVD هو أول 90 حرفاً من الوصف، فنُظهر أنه مقطوع بدل أن ينتهي وسط كلمة
    var rest = m[2], cut = it.source === "NVD" && rest.length >= 85 && !/[.!?)]$/.test(rest);
    return { id: m[1], rest: cut ? rest.replace(/\s+\S{0,12}$/, "") + "…" : rest, raw: rest };
  };
  // العدد مع المعدود. العربية: 1 دقيقة، 2 دقيقتين، 3-10 دقائق، 11+ دقيقة. الإنجليزية: 1 minute، 2 minutes
  R.count = function (n, one, two, few, many) { return n === 1 ? one : n === 2 ? two : R.nf.format(n) + " " + (n <= 10 ? few : many); };
  R.countL = function (n, ar, en) { return R.en ? R.nf.format(n) + " " + (n === 1 ? en[0] : en[1]) : R.count(n, ar[0], ar[1], ar[2], ar[3]); };
  R.ago = function (d) {
    var m = Math.max(0, Math.round((Date.now() - d) / 6e4));
    if (m < 1) return L("الآن", "just now");
    if (m < 60) return R.en ? R.countL(m, null, ["minute", "minutes"]) + " ago" : "قبل " + R.count(m, "دقيقة", "دقيقتين", "دقائق", "دقيقة");
    var h = Math.round(m / 60); if (h < 24) return R.en ? R.countL(h, null, ["hour", "hours"]) + " ago" : "قبل " + R.count(h, "ساعة", "ساعتين", "ساعات", "ساعة");
    var dd = Math.round(h / 24); return R.en ? R.countL(dd, null, ["day", "days"]) + " ago" : "قبل " + R.count(dd, "يوم", "يومين", "أيام", "يوماً");
  };
  R.dayLabel = function (t) {
    var x = new Date(t); x.setHours(0, 0, 0, 0);
    var today = new Date(); today.setHours(0, 0, 0, 0);
    var diff = Math.round((today - x) / 864e5);
    return diff === 0 ? L("اليوم", "Today") : diff === 1 ? L("أمس", "Yesterday") : R.dayF.format(t);
  };
  R.at = function (t) { return R.dayLabel(t) + L("، الساعة ", ", ") + R.timeF.format(t); };
  // تطبيع للبحث: حروف صغيرة، بلا تشكيل، وتوحيد الألف والياء والتاء المربوطة
  R.norm = function (s) {
    return String(s || "").toLowerCase().replace(/[ً-ْـ]/g, "").replace(/[أإآ]/g, "ا").replace(/ى/g, "ي").replace(/ة/g, "ه");
  };

  // ---------- نصوص الصفحة الثابتة بالإنجليزية: data-en (النص)، data-en-placeholder، data-en-aria-label، data-en-title، data-en-content
  function applyStatic() {
    if (!R.en) return;
    document.querySelectorAll("[data-en]").forEach(function (e) { e.textContent = e.getAttribute("data-en"); });
    ["placeholder", "aria-label", "title", "content"].forEach(function (a) {
      document.querySelectorAll("[data-en-" + a + "]").forEach(function (e) { e.setAttribute(a, e.getAttribute("data-en-" + a)); });
    });
  }
  applyStatic();

  // ---------- مفتاح اللغة: يحفظ الاختيار ويعيد تحميل الصفحة نفسها (مع الفلاتر في الرابط)
  var lb = R.$("lang");
  if (lb) {
    lb.textContent = R.en ? "ع" : "EN";
    lb.setAttribute("aria-label", R.en ? "التبديل إلى العربية" : "Switch to English");
    lb.setAttribute("lang", R.en ? "ar" : "en");
    lb.onclick = function () {
      R.store("radar-lang", R.en ? "ar" : "en");
      var u = new URL(location.href); u.searchParams.delete("lang");
      location.replace(u.href);
    };
  }

  // ---------- الوضع الليلي/الفاتح (القيمة المحفوظة تُطبَّق مبكراً من سطر في <head>)
  var tb = R.$("theme");
  if (tb) tb.onclick = function () {
    var cur = document.documentElement.dataset.theme || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    var next = cur === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next; R.store("radar-theme", next);
  };

  // ---------- حالة التحديث في الرأس
  // [UX] source health from the pipeline: one failing source is "a temporary source problem", never "the site is down"
  R.SRC_NAMES = { kev: L("قائمة CISA", "CISA list"), nvd: "NVD", rss: L("خلاصات الأخبار", "News feeds"), upd: L("نشرات الشركات", "Vendor bulletins") };
  R.healthIssues = function (health) {
    var out = [];
    Object.keys(R.SRC_NAMES).forEach(function (k) {
      var h = health && health[k]; if (!h || typeof h !== "object") return;
      if (h.state === "fail") out.push({ k: k, level: "fail", text: R.SRC_NAMES[k] + L(": تعذّر الجلب في آخر ", ": fetch failed in the last ") + (R.en ? (h.fails_in_a_row | 0) + " attempt(s)" : R.count(h.fails_in_a_row | 0, "محاولة", "محاولتين", "محاولات", "محاولة"))
        + (h.last_ok ? L("، وآخر نجاح ", ", last success ") + R.ago(Date.parse(h.last_ok)) : "") });
      else if (h.state === "partial") out.push({ k: k, level: "partial", text: R.SRC_NAMES[k] + L(": تعذّر جلب بعض الخلاصات في آخر دورة", ": some feeds failed in the last cycle") });
    });
    return out;
  };
  R.status = function (state, genAt, health) {
    var s = R.$("status"), t = R.$("status-text"); if (!s) return;
    s.classList.remove("loading", "stale", "down", "warn");
    if (state === "loading") { s.classList.add("loading"); t.textContent = L("جارٍ التحميل", "Loading"); s.title = ""; return; }
    if (state === "error") { s.classList.add("down"); t.textContent = L("تعذّر التحميل", "Could not load"); s.title = L("لم نتمكن من قراءة ملف البيانات.", "The data file could not be read."); return; }
    var h = (Date.now() - genAt) / 36e5;
    t.textContent = L("آخر تحديث ", "Updated ") + R.ago(genAt);
    s.title = L("يتحدث كل ساعة. آخر تحديث الساعة ", "Updates every hour. Last update at ") + R.timeF.format(genAt);
    var iss = R.healthIssues(health), fails = iss.filter(function (x) { return x.level === "fail"; });
    s.classList.remove("warn");
    if (fails.length && h <= 2) {
      s.classList.add("warn"); t.textContent += L("، مشكلة مؤقتة في أحد المصادر", ", a source has a temporary problem");
    }
    if (iss.length) s.title += "\n" + iss.map(function (x) { return x.text; }).join("\n") + L("\nبقية المصادر تعمل، والبيانات الظاهرة من آخر جلب ناجح.", "\nThe other sources work; what you see comes from the last successful fetch.");
    if (h > 2) {
      s.classList.add("stale"); t.textContent += L(" (متأخر عن موعده)", " (overdue)");
      s.title = L("يتحدث عادةً كل ساعة، وآخر تحديث وصل ", "Usually updates every hour; the last update arrived ") + R.at(genAt)
        + L(". قد يكون جهاز الرادار مطفأً.", ". The radar machine may be switched off.");
    }
  };

  // ---------- تحميل البيانات والتحقق منها
  // البيانات تأتي من ملف ينتجه الوكيل، ومع ذلك نتحقق من كل حقل: نص يبقى نصاً، والدرجة رقم بين 0 و10، والخطورة من القيم المعروفة
  function str(v, max) { return typeof v === "string" ? v.slice(0, max || 2000) : ""; }
  function clean(it, genAt) {
    if (!it || typeof it !== "object") return null;
    var o = {
      id: str(it.id, 64), type: R.TYPES[it.type] ? it.type : "gen", title: str(it.title, 300), summary: str(it.summary, 1200),
      system: str(it.system, 200), source: str(it.source, 120), link: str(it.link, 600), date: str(it.date, 40),
      advice: str(it.advice, 400), kev: it.kev === true, linkBad: it.link_bad === true,
      sumSrc: ({ llm: 1, template: 1, failed: 1, pending: 1 })[it.sum_src] ? it.sum_src : ""
    };
    // ملفات قديمة: الملخص القالبي يُعرف من بدايته
    if (!o.sumSrc && /^ثغرة أمنية خطورتها/.test(o.summary)) o.sumSrc = "template";
    if (!o.id || !o.title) return null;
    var sc = typeof it.score === "number" && isFinite(it.score) && it.score >= 0 && it.score <= 10 ? it.score : null;
    o.score = sc;
    o.severity = o.type === "vul" ? (R.SEV[it.severity] ? it.severity : "unknown") : null;
    var rs = typeof it.risk === "number" && isFinite(it.risk) && it.risk >= 0 && it.risk <= 100 ? Math.round(it.risk) : null;
    o.risk = o.type === "vul" ? rs : null;
    o.riskLevel = o.type === "vul" ? (rs != null && R.RISK[it.risk_level] && it.risk_level !== "unknown" ? it.risk_level : "unknown") : null;
    if (o.type === "vul") {   // [UX] separate statuses; anything unexpected falls back to "unknown", never to a claim
      o.expl = o.kev ? "confirmed" : ({ poc: 1, none: 1 })[it.expl] ? it.expl : "unknown";
      o.fix = ({ fixed: 1, workaround: 1, no_fix: 1 })[it.fix] ? it.fix : "unknown";
      o.pubExploit = it.pub_exploit === true;
      o.page = it.page === true && /^CVE-\d{4}-\d{4,}$/.test(o.id);   // a shareable page exists at v/<CVE>.html
    }
    o.t = Date.parse(o.date) || genAt;
    if (o.type === "upd") {   // [CTI] security update fields, validated like the rest
      o.utype = R.UTYPE[it.utype] ? it.utype : "advisory";
      o.product = str(it.product, 120); o.fixed = str(it.fixed, 120); o.affected = str(it.affected, 200);
      o.cves = Array.isArray(it.cves) ? it.cves.filter(function (c) { return typeof c === "string" && /^CVE-\d{4}-\d{4,}$/.test(c); }).slice(0, 12) : [];
      o.cveN = typeof it.cve_n === "number" && it.cve_n >= 0 ? Math.min(it.cve_n, 999) : o.cves.length;
      o.vendorExploited = it.vendor_exploited === true; o.action = it.action === true;
    }
    return o;
  }
  // cache: "no-cache" يسمح للمتصفح بإعادة استخدام نسخته إذا لم يتغير الملف (رد 304) بدل تنزيله كاملاً كل مرة
  R.load = function () {
    R.status("loading");
    return fetch("data.json")   // preloaded in <head>; the browser may reuse its copy for 10 minutes (GitHub Pages max-age)
      .then(function (r) { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); })
      .then(function (d) {
        if (!d || !Array.isArray(d.items)) throw new Error("bad-format");
        var genAt = Date.parse(d.generated_at) || Date.now(), seen = {}, items = [];
        d.items.forEach(function (raw) { var it = clean(raw, genAt); if (it && !seen[it.id]) { seen[it.id] = 1; items.push(it); } });
        R.status("ok", genAt, d.health);
        R.items = items;
        return { genAt: genAt, items: items, raw: d };
      })
      .catch(function (err) { R.status("error"); throw err; });
  };

  // ---------- معاملات الرابط بعد # (الفلاتر و«v» لنافذة التفاصيل)
  R.hashParams = function () { return new URLSearchParams(location.hash.slice(1)); };
  R.setHash = function (p) {
    var h = p.toString();
    try { history.replaceState(null, "", h ? "#" + h : location.pathname + location.search); } catch (e) {}
  };

  // ---------- التفاصيل (الوصف الأصلي، تاريخ آخر تحديث، بيانات CISA) في ملف منفصل يُحمَّل عند الحاجة فقط
  var detailsP = null;
  R.loadDetails = function () {
    if (!detailsP) detailsP = fetch("details.json", { cache: "no-cache" })
      .then(function (r) { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); })
      .then(function (d) {
        var items = (d && d.items && typeof d.items === "object") ? d.items : {};
        Object.keys(items).forEach(function (k) { var x = items[k]; if (!x || typeof x !== "object") delete items[k]; else if (typeof x.text !== "string") x.text = ""; });
        return items;
      })
      .catch(function (e) { detailsP = null; throw e; });
    return detailsP;
  };
  R.cisaUrl = function (id) { return "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + encodeURIComponent(id); };
  R.fmtDate = function (s) { var t = Date.parse(s); return t ? R.dateF.format(t) : ""; };
  // تاريخ العنصر: لعناصر قائمة CISA هو تاريخ إدراجها في القائمة لا تاريخ نشر الثغرة
  R.dateLabel = function (it) { return it.source === "CISA KEV" ? L("أُدرجت في قائمة CISA", "Added to CISA list") : L("تاريخ النشر", "Published"); };

  // ---------- نافذة تفاصيل الثغرة
  var dlg = null, dlgItem = null;
  function fact(dl, label, node, note) {
    var row = R.el("div", "fact");
    row.appendChild(R.el("dt", null, label));
    var dd = R.el("dd"); if (typeof node === "string") dd.textContent = node; else dd.appendChild(node);
    if (note) dd.appendChild(R.el("small", null, note));
    row.appendChild(dd); dl.appendChild(row);
    return dd;
  }
  function afterClose() {
    var p = R.hashParams();
    if (p.has("v")) { p.delete("v"); R.setHash(p); }
    dlgItem = null;
  }
  function closeDlg() { if (dlg && dlg.open) dlg.close(); afterClose(); }
  function ensureDialog() {
    if (dlg) return dlg;
    dlg = R.el("dialog", "detail"); dlg.setAttribute("aria-labelledby", "d-title");
    // تنظيف الرابط عند الإغلاق: حدث close لا يصل دائماً (في بعض المتصفحات والتبويبات الخلفية)، فننظفه أيضاً في كل طريق إغلاق نتحكم به
    dlg.addEventListener("close", afterClose);
    dlg.addEventListener("cancel", function () { setTimeout(afterClose, 0); });   // زر Esc
    // الضغط خارج الصندوق يغلق النافذة
    dlg.addEventListener("click", function (e) { if (e.target === dlg) closeDlg(); });
    document.body.appendChild(dlg);
    return dlg;
  }
  R.openDetail = function (it) {
    var d = ensureDialog(); dlgItem = it; d.textContent = "";
    var sv = R.sevOf(it), cv = R.splitCve(it), id = cv.id || it.id, kevSrc = it.source === "CISA KEV";
    var box = R.el("article", "d-box"); box.style.setProperty("--c", "var(--s-" + sv + ")");
    var head = R.el("header", "d-head");
    var close = R.el("button", "icon-btn d-close"); close.type = "button"; close.setAttribute("aria-label", L("إغلاق", "Close"));
    close.appendChild(R.svg("svg", { width: 18, height: 18, viewBox: "0 0 24 24", "aria-hidden": "true" })).appendChild(R.svg("path", { d: "M6 6l12 12M18 6 6 18", stroke: "currentColor", "stroke-width": 2, "stroke-linecap": "round" }));
    close.onclick = closeDlg;
    var h = R.el("h2", "d-id"); h.id = "d-title"; h.appendChild(R.el("bdi", null, id)); head.appendChild(h);
    var tags = R.el("div", "d-tags");
    var sevP = tags.appendChild(R.el("span", "pill", L("الخطورة: ", "Severity: ") + R.SEV[sv])); sevP.dataset.sev = sv;
    tags.appendChild(R.statusPill("expl", it, true));
    tags.appendChild(R.statusPill("fix", it, true));
    head.appendChild(tags); head.appendChild(close);
    box.appendChild(head);
    box.classList.toggle("is-patched", R.patched.has(it.id));

    // الدرجة: رقم كبير + مقياس من 10
    var scoreBox = R.el("section", "d-score");
    var big = R.el("div", "d-num");
    var bigN = big.appendChild(R.el("b", "num", it.score != null ? Number(it.score).toFixed(1) : "?"));
    if (it.score != null) { bigN.dataset.count = it.score; bigN.dataset.dec = "1"; }
    big.appendChild(R.el("span", null, it.score != null ? L("من 10 (CVSS)", "out of 10 (CVSS)") : L("لم تُقيَّم بعد في NVD", "Not yet scored by NVD")));
    scoreBox.appendChild(big);
    var meter = R.el("div", "d-meter"); meter.setAttribute("aria-hidden", "true");
    var fill = R.el("span"); fill.style.width = (it.score != null ? it.score * 10 : 0) + "%"; meter.appendChild(fill);
    ["4", "7", "9"].forEach(function (x) { var tk = R.el("i"); tk.style.insetInlineStart = (x * 10) + "%"; meter.appendChild(tk); });
    scoreBox.appendChild(meter);
    var scale = R.el("div", "d-scale"); scale.setAttribute("aria-hidden", "true");
    (R.en ? ["Low", "Medium 4+", "High 7+", "Critical 9+"] : ["منخفضة", "متوسطة 4+", "عالية 7+", "حرجة 9+"]).forEach(function (x) { scale.appendChild(R.el("span", null, x)); });
    scoreBox.appendChild(scale);
    box.appendChild(scoreBox);
    box.appendChild(R.levelToggle());
    var simpleSec = R.el("section", "d-sec d-simple"); simpleSec.dataset.layer = "simple";
    simpleSec.appendChild(R.el("h3", null, L("بكلام بسيط", "In plain words")));
    var simpleBody = simpleSec.appendChild(R.el("div")); simpleBody.appendChild(R.el("span", "skel"));
    box.appendChild(simpleSec);

    // [UX] Exploitation and remediation, side by side: a vulnerability can be exploited AND fixed at the same time
    var stSec = R.el("section", "d-sec d-status");
    stSec.appendChild(R.el("h3", null, L("حالة الاستغلال والإصلاح", "Exploitation and fix status")));
    var stGrid = R.el("div", "d-st-grid");
    var eb = R.el("div", "d-st"); eb.appendChild(R.el("span", "d-label", L("الاستغلال", "Exploitation"))); eb.appendChild(R.statusPill("expl", it));
    eb.appendChild(R.el("p", "d-note", it.expl === "confirmed" ? L("مدرجة في قائمة CISA للثغرات التي ثبت استغلالها.", "Listed in CISA's Known Exploited Vulnerabilities catalog.")
      : it.expl === "none" ? R.EXPL_NOTE : L("لم تصلنا بيانات المراجع من NVD لهذه الثغرة بعد، فلا نحكم على حالتها.", "NVD's reference data for this vulnerability has not reached us yet, so we make no call.")));
    if (it.expl === "poc") eb.appendChild(R.el("p", "d-note d-warn", L("توجد شيفرة أو شرح علني يبيّن أنها قابلة للاستغلال (وسم «Exploit» في NVD أو وصف الجهة المبلّغة). هذا يرفع احتمال الهجوم، لكنه ليس إثباتاً لهجوم فعلي.", "Code or a public write-up shows it can be exploited (an NVD “Exploit” tag or the reporter's description). That raises the chance of attacks but is not proof of one.")));
    stGrid.appendChild(eb);
    var fb = R.el("div", "d-st"); fb.appendChild(R.el("span", "d-label", L("الإصلاح", "Fix"))); fb.appendChild(R.statusPill("fix", it));
    var fixNote = R.el("p", "d-note", it.fix === "unknown"
      ? L("لم نجد إثباتاً محدداً لإصلاح في مصادرنا (نشرات الشركات أو رابط موسوم «Patch» في NVD). هذا لا يعني عدم وجود إصلاح: راجع موقع الشركة.",
          "We found no specific proof of a fix in our sources (vendor bulletins or an NVD reference tagged “Patch”). That does not mean none exists: check the vendor's site.")
      : "…");
    fb.appendChild(fixNote);
    stGrid.appendChild(fb);
    stSec.appendChild(stGrid);
    var fixFacts = R.el("dl", "facts d-fix"); fixFacts.hidden = true; stSec.appendChild(fixFacts);
    // personal mark, kept in this browser only
    var mine = R.el("label", "mine");
    var cb = R.el("input"); cb.type = "checkbox"; cb.checked = R.patched.has(it.id);
    cb.onchange = function () { var on = R.patched.toggle(it.id); cb.checked = on; box.classList.toggle("is-patched", on); };
    mine.appendChild(cb);
    var mt = R.el("span"); mt.appendChild(R.el("b", null, L("تم تحديث المنتج لدي", "I have updated this product")));
    mt.appendChild(R.el("small", null, L("علامة شخصية تُحفظ في متصفحك فقط، ولا تعني أن الثغرة أُصلحت لدى غيرك.", "A personal mark kept in this browser only. It does not mean the flaw is fixed for anyone else.")));
    mine.appendChild(mt); stSec.appendChild(mine);
    box.appendChild(stSec);

    // [CTI] Risk score: number + level now (from data.json), factor breakdown when details.json arrives
    var riskSec = R.el("section", "d-sec d-risk"); riskSec.style.setProperty("--c", "var(--s-" + (it.riskLevel || "unknown") + ")");
    var rh = R.el("div", "d-risk-head");
    var rn = R.el("div", "d-risk-num");
    var rnN = rn.appendChild(R.el("b", "num", it.risk != null ? String(it.risk) : "?"));
    if (it.risk != null) { rnN.dataset.count = it.risk; rnN.dataset.dec = "0"; }
    rn.appendChild(R.el("span", null, it.risk != null ? L("من 100", "out of 100") : ""));
    rh.appendChild(rn);
    var rt = R.el("div");
    rt.appendChild(R.el("h3", null, L("درجة الخطر: ", "Risk score: ") + R.RISK[it.riskLevel || "unknown"]));
    rt.appendChild(R.el("p", "d-note", it.risk != null
      ? L("أولوية التصرف، محسوبة من درجة CVSS وثبوت الاستغلال ومعلومات الاستغلال المنشورة وعمر الثغرة وتوفر الإصلاح. تختلف عن خطورة CVSS أعلاه.",
          "Priority for action, computed from the CVSS score, confirmed exploitation, published exploit information, age and patch availability. Separate from the CVSS severity above.")
      : L("لا نحسب درجة لثغرة بلا درجة CVSS وغير مدرجة في قائمة CISA، بدل أن نعرض رقماً غير موثوق.",
          "We do not score a vulnerability with no CVSS score and no CISA listing, rather than show an unreliable number.")));
    rh.appendChild(rt); riskSec.appendChild(rh);
    var rBody = R.el("div"); rBody.dataset.layer = "tech"; riskSec.appendChild(rBody);
    if (it.risk != null) rBody.appendChild(R.el("span", "skel"));
    box.appendChild(riskSec);

    var desc = R.el("section", "d-sec"); desc.dataset.layer = "tech";
    desc.appendChild(R.el("h3", null, L("وصف الثغرة", "Description")));
    var title = R.el("p", "d-title-text", cv.rest || it.title); title.setAttribute("dir", "auto"); desc.appendChild(title);
    var orig = R.el("div", "d-orig"); orig.appendChild(R.el("span", "skel"));
    desc.appendChild(orig);
    box.appendChild(desc);

    var sum = R.el("section", "d-sec");
    sum.appendChild(R.el("h3", null, L("الملخص بالعربية", "Arabic summary")));
    var hasSum = it.summary && (it.sumSrc === "llm" || it.sumSrc === "template");
    if (hasSum) {
      var sp = R.el("p", "d-sum", it.summary); sp.setAttribute("dir", "rtl"); sp.setAttribute("lang", "ar"); sum.appendChild(sp);
      sum.appendChild(R.el("p", "d-note", it.sumSrc === "llm"
        ? L("ملخص آلي كتبه نموذج لغوي (Qwen3) يعمل على جهاز الرادار. قد يخطئ، والوصف الأصلي أعلاه هو المرجع.",
            "Machine-written by a language model (Qwen3) running on the radar machine. It can be wrong; the original description above is the reference.")
        : L("ملخص مبني من بيانات الثغرة نفسها (الدرجة والمنتج)، بلا نموذج لغوي.", "Built from the vulnerability's own data (score and product), without a language model.")));
    } else {
      var n = R.el("div", "notice"); n.style.setProperty("--c", "var(--s-medium)");
      n.appendChild(R.el("b", null, it.sumSrc === "failed" ? L("تعذّر إنشاء ملخص عربي موثوق", "No reliable Arabic summary could be produced") : L("الملخص العربي لم يُكتب بعد", "The Arabic summary has not been written yet")));
      n.appendChild(R.el("p", null, it.sumSrc === "failed"
        ? L("رفض فحص الجودة الملخص المقترح (لغة أو أرقام لا تطابق المصدر)، فلم ننشره. اعتمد على الوصف الأصلي.",
            "The quality check rejected the proposed summary (language or numbers that do not match the source), so it was not published. Rely on the original description.")
        : L("سيُضاف في إحدى دورات التحديث القادمة. حتى ذلك الحين اعتمد على الوصف الأصلي.", "It will be added in an upcoming update cycle. Until then, rely on the original description.")));
      sum.appendChild(n);
    }
    box.appendChild(sum);

    var facts = R.el("section", "d-sec"); facts.dataset.layer = "tech";
    facts.appendChild(R.el("h3", null, L("البيانات", "Facts")));
    var dl = R.el("dl", "facts");
    fact(dl, L("التصنيف", "Rating"), R.SEV[sv], it.score != null ? L("حسب سلّم NVD لدرجة CVSS", "NVD's CVSS severity scale") : L("تظهر الدرجة حين تقيّمها NVD", "The score appears once NVD rates it"));
    fact(dl, R.dateLabel(it), R.fmtDate(it.date) || L("غير متوفر", "Not available"));
    var pubN = kevSrc ? fact(dl, L("تاريخ النشر في NVD", "Published in NVD"), "…") : null;
    var mod = fact(dl, L("آخر تحديث في NVD", "Last modified in NVD"), "…");
    var seen = fact(dl, L("رصدها الرادار", "First seen by the radar"), "…");
    fact(dl, L("المنتج المتأثر", "Affected product"), R.el("bdi", null, R.sysName(it.system)),
      kevSrc ? L("من بيانات CISA", "From CISA data") : L("مستخرج آلياً من نص الوصف، تحقق منه في المصدر", "Extracted automatically from the description; verify it at the source"));
    var expl = fact(dl, L("حالة الاستغلال", "Exploitation"), it.kev ? L("ثبت استغلالها بحسب CISA", "Known exploited, per CISA") : R.EXPL[it.expl][0],
      it.kev ? null : L("ليست في قائمة CISA للثغرات المستغلة حتى آخر تحديث، وهذا لا يعني أنها آمنة", "Not in CISA's Known Exploited Vulnerabilities list as of the last update. That does not make it safe."));
    fact(dl, L("مصدر الرصد", "Detected via"), R.srcName(it.source));
    var vec = fact(dl, L("متجه CVSS", "CVSS vector"), "…"); vec.parentNode.hidden = true;
    facts.appendChild(dl);
    box.appendChild(facts);

    var kevSec = R.el("section", "d-sec d-kev"); kevSec.hidden = true; box.appendChild(kevSec);
    var tlSec = R.el("section", "d-sec"); tlSec.appendChild(R.el("h3", null, L("الخط الزمني", "Timeline")));
    var tlBody = tlSec.appendChild(R.el("div")); tlBody.appendChild(R.el("span", "skel")); box.appendChild(tlSec);
    var relSec = R.el("section", "d-sec"); relSec.appendChild(R.el("h3", null, L("محتوى مرتبط", "Related")));
    var relBody = relSec.appendChild(R.el("div")); relBody.appendChild(R.el("span", "skel")); box.appendChild(relSec);

    if (it.advice) {
      var adv = R.el("section", "d-sec"); adv.dataset.layer = "tech";   // the plain level has its own "what should I do"
      adv.appendChild(R.el("h3", null, L("ماذا تفعل", "What to do")));
      adv.appendChild(R.el("p", null, R.ADVICE));
      box.appendChild(adv);
    }

    var links = R.el("footer", "d-links");
    var nvd = "https://nvd.nist.gov/vuln/detail/" + encodeURIComponent(id);
    var srcUrl = kevSrc ? R.cisaUrl(id) : R.safeUrl(it.link);
    if (srcUrl) links.appendChild(R.link(R.el("a", "btn primary", kevSrc ? L("المصدر الأصلي (CISA)", "Original source (CISA)") : L("المصدر الأصلي (NVD)", "Original source (NVD)")), srcUrl));
    if (kevSrc) links.appendChild(R.link(R.el("a", "btn", L("صفحة الثغرة في NVD", "NVD entry")), nvd));
    var shareTxt = L("نسخ رابط هذه الصفحة", "Copy link");
    var share = R.el("button", "btn", shareTxt); share.type = "button";
    share.onclick = function () {
      (navigator.clipboard ? navigator.clipboard.writeText(location.href) : Promise.reject()).then(function () { share.textContent = L("نُسخ الرابط", "Link copied"); },
        function () { share.textContent = L("انسخه من شريط العنوان", "Copy it from the address bar"); });
      setTimeout(function () { share.textContent = shareTxt; }, 2500);
    };
    links.appendChild(share);
    if (it.page) { var pg = R.el("a", "btn", L("صفحة مستقلة للمشاركة", "Shareable page")); pg.href = "v/" + encodeURIComponent(it.id) + ".html"; links.appendChild(pg); }
    var sv2 = R.el("button", "btn"); sv2.type = "button";
    function paintSave() { sv2.textContent = R.saved.has(it.id) ? L("محفوظة ✓ (إزالة)", "Saved ✓ (remove)") : L("احفظها للرجوع إليها", "Save for later"); }
    sv2.onclick = function () { R.saved.toggle(it.id); paintSave(); }; paintSave();
    links.appendChild(sv2);
    box.appendChild(links);
    d.appendChild(box);

    var p = R.hashParams(); p.set("v", it.id); R.setHash(p);
    if (!d.open) { if (d.showModal) d.showModal(); else d.setAttribute("open", ""); }
    R.applyLevel(box); R.recent.add(it.id, (cv.id ? cv.id + " " : "") + (cv.rest || it.title));
    close.focus({ preventScroll: true }); d.scrollTop = 0;
    animateDetail(d, box);

    R.loadDetails().then(function (all) {
      if (dlgItem !== it) return;
      var x = all[it.id] || {};
      orig.textContent = "";
      if (x.text) {
        // عنوان ثغرات NVD هو أول 90 حرفاً من الوصف نفسه، فلا نكرره
        if (cv.raw && x.text.indexOf(cv.raw.replace(/\s+$/, "")) === 0) title.hidden = true;
        orig.appendChild(R.el("span", "d-label", kevSrc ? L("الوصف الأصلي من CISA", "Original description from CISA") : L("الوصف الأصلي من NVD", "Original description from NVD")));
        var t = R.el("p", "d-en", x.text); t.setAttribute("dir", "ltr"); t.setAttribute("lang", "en"); orig.appendChild(t);
      } else orig.appendChild(R.el("p", "d-note", L("الوصف الأصلي غير متوفر في بياناتنا. افتح المصدر للاطلاع عليه.", "The original description is not in our data. Open the source to read it.")));
      if (pubN) pubN.textContent = x.nvd_published ? R.fmtDate(x.nvd_published) : L("لم نسجّله بعد", "Not recorded yet");
      mod.textContent = x.modified ? R.fmtDate(x.modified) : L("لم نسجّله بعد", "Not recorded yet");
      if (!x.modified) mod.appendChild(R.el("small", null, L("يُجلب تدريجياً في دورات التحديث", "Fetched gradually during update cycles")));
      seen.textContent = x.seen ? R.fmtDate(x.seen) + L("، الساعة ", ", ") + R.timeF.format(Date.parse(x.seen)) : L("غير مسجّل", "Not recorded");
      renderRisk(rBody, it, x);
      renderFix(fixNote, fixFacts, it, x.fix_info);
      renderSimple(simpleBody, x.simple); renderTimeline(tlBody, x.timeline); renderRelated(relBody, x.related, x.simple);
      if (x.vector) { vec.textContent = ""; var vb = R.el("bdi", "d-vec", (x.cvss_ver ? "v" + x.cvss_ver + " " : "") + x.vector); vb.setAttribute("dir", "ltr"); vec.appendChild(vb); vec.parentNode.hidden = false; }
      if (it.kev) {
        if (x.kev_added) expl.textContent = L("ثبت استغلالها: أضافتها CISA إلى قائمتها في ", "Known exploited: CISA added it to its list on ") + R.fmtDate(x.kev_added);
        kevSec.hidden = false; kevSec.textContent = "";
        kevSec.appendChild(R.el("h3", null, L("بيانات الاستغلال من CISA", "CISA exploitation data")));
        var kd = R.el("dl", "facts");
        if (x.kev_ransom) fact(kd, L("حملات الفدية", "Ransomware use"), x.kev_ransom === "Known" ? L("استُخدمت في حملات فدية معروفة", "Used in known ransomware campaigns") : L("غير معروف إن استُخدمت في حملات فدية", "Unknown whether used in ransomware campaigns"));
        if (x.kev_due) fact(kd, L("الموعد النهائي للإصلاح", "Remediation due date"), R.fmtDate(x.kev_due), L("حددته CISA للجهات الحكومية الأمريكية", "Set by CISA for US federal agencies"));
        if (x.kev_action) { var ka = R.el("span", "d-en", x.kev_action); ka.setAttribute("dir", "ltr"); ka.setAttribute("lang", "en"); fact(kd, L("الإجراء المطلوب", "Required action"), ka); }
        if (!kd.children.length) kd.appendChild(R.el("p", "d-note", L("تفاصيل CISA لهذه الثغرة لم تُسجَّل بعد.", "CISA details for this vulnerability are not recorded yet.")));
        kevSec.appendChild(kd);
        kevSec.dataset.layer = "tech"; R.applyLevel(box);   // CISA details belong to the technical level
      }
    }).catch(function () {
      if (dlgItem !== it) return;
      orig.textContent = ""; orig.appendChild(R.el("p", "d-note", L("تعذّر تحميل التفاصيل الإضافية (الوصف الأصلي وتاريخ التحديث). البيانات أعلاه من الملف الرئيسي.",
        "Could not load the extra details (original description and update date). The facts above come from the main data file.")));
      mod.textContent = L("غير متوفر", "Not available"); seen.textContent = L("غير متوفر", "Not available");
      rBody.textContent = "";
      if (pubN) pubN.textContent = L("غير متوفر", "Not available");
      if (it.fix !== "unknown") fixNote.textContent = L("تعذّر تحميل تفاصيل الإصلاح.", "Could not load the fix details.");
      [simpleBody, tlBody, relBody].forEach(function (b) { b.textContent = ""; b.appendChild(R.el("p", "d-note", L("تعذّر تحميل هذا الجزء.", "Could not load this part."))); });
    });
  };
  // ---------- [UX] Details window motion: numbers count up from 0 and sections appear one by one as they scroll
  // into view. Content is always in the page (screen readers and print get it at once); with reduced motion nothing moves.
  function countUp(n) {
    var to = Number(n.dataset.count), dec = Number(n.dataset.dec) || 0, t0 = null, dur = 900;
    if (!isFinite(to)) return;
    if (R.reduced) { n.textContent = to.toFixed(dec); return; }
    n.textContent = (0).toFixed(dec);
    function step(ts) {
      if (t0 === null) t0 = ts;
      var p = Math.min((ts - t0) / dur, 1), e = 1 - Math.pow(1 - p, 3);
      n.textContent = (to * e).toFixed(dec);
      if (p < 1) requestAnimationFrame(step);
    }
    requestAnimationFrame(step);
    setTimeout(function () { n.textContent = to.toFixed(dec); }, dur + 400);
  }
  function animateDetail(d, box) {
    var counted = new WeakSet();
    function fire(sec) {
      if (sec.classList.contains("in")) return;
      sec.classList.add("in");
      sec.querySelectorAll("[data-count]").forEach(function (n) { if (!counted.has(n)) { counted.add(n); countUp(n); } });
    }
    var secs = [].slice.call(box.children).filter(function (c) { return !c.classList.contains("d-head"); });
    if (R.reduced) { secs.forEach(fire); return; }
    secs.forEach(function (s, i) { s.classList.add("rv"); s.style.setProperty("--rv-d", Math.min(i, 3) * 70 + "ms"); });
    // a section is shown once its top comes within the visible part of the window (checked on open and on every scroll)
    function check() {
      var bottom = d.getBoundingClientRect().bottom - 40;
      secs.forEach(function (s) { if (s.getBoundingClientRect().top < bottom) fire(s); });
    }
    d.addEventListener("scroll", check, { passive: true });
    window.addEventListener("resize", check);
    setTimeout(check, 30);
    d.addEventListener("close", function () { d.removeEventListener("scroll", check); window.removeEventListener("resize", check); secs.forEach(fire); }, { once: true });
  }

  // ---------- [UX] Beginner layer, timeline and related content (built by the pipeline from the record's own facts)
  var TERM = R.en ? { cve: ["CVE", "A worldwide ID for each known vulnerability."], cvss: ["CVSS", "A 0 to 10 scale of severity; 9+ is critical, 7 to 8.9 high."],
      kev: ["CISA KEV", "The US agency's list of vulnerabilities attackers are known to exploit."], poc: ["Proof of concept", "Public code or a write-up showing a flaw can be exploited; not proof of an attack."],
      patch: ["Patch", "A new version that fixes the flaw; it protects you only once installed."] }
    : { cve: ["CVE", "رقم تعريف عالمي لكل ثغرة معروفة."], cvss: ["CVSS", "مقياس خطورة من 0 إلى 10؛ 9 فأكثر حرجة، و7 إلى 8.9 عالية."],
      kev: ["قائمة CISA (KEV)", "قائمة الوكالة الأمريكية للثغرات التي ثبت أن المهاجمين استغلوها."], poc: ["إثبات المفهوم (PoC)", "شيفرة أو شرح علني يبيّن أن الثغرة قابلة للاستغلال، وليس دليلاً على هجوم فعلي."],
      patch: ["التحديث الأمني", "إصدار تصلح فيه الشركة الثغرة، ولا يحميك إلا بعد تثبيته."] };
  // Radar Learn dictionary, loaded once on first use: {key: {name, simple, tech, lesson}}
  var glossaryP = null;
  R.glossary = function () {
    if (!glossaryP) glossaryP = fetch("learn/index.json").then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
      .then(function (d) { var m = {}; (d.terms || []).forEach(function (t) { if (t && t.key) m[t.key] = t; }); R.learnIndex = d; return m; })
      .catch(function (e) { glossaryP = null; throw e; });
    return glossaryP;
  };
  function renderSimple(box, sm) {
    box.textContent = "";
    var qa = sm && Array.isArray(sm[R.lang]) ? sm[R.lang] : [];
    if (!qa.length) { box.appendChild(R.el("p", "d-note", L("لا يتوفر شرح مبسّط لهذه الثغرة بعد. الوصف الأصلي في المستوى التقني.", "No plain explanation for this one yet. The original description is on the technical level."))); return; }
    var dl = R.el("dl", "d-qa");
    qa.forEach(function (p) { if (!Array.isArray(p)) return; var w = R.el("div"); w.appendChild(R.el("dt", null, String(p[0]))); w.appendChild(R.el("dd", null, String(p[1]))); dl.appendChild(w); });
    box.appendChild(dl);
    var ts = (sm.terms || []).filter(function (t) { return /^[a-z0-9-]+$/.test(t); });
    if (ts.length) {
      var ul = R.el("ul", "d-terms");
      // each term links to its Radar Learn dictionary entry; definitions come from learn/index.json (Arabic), with the
      // built-in English lines for the core terms. Until the dictionary loads, the built-in lines are shown.
      var fill = function (gl) {
        ul.textContent = "";
        ts.forEach(function (t) {
          var g = gl && gl[t], b = TERM[t];
          if (!g && !b) return;
          var li = R.el("li"), a = R.el("a"); a.href = "learn.html#t-" + t;
          a.appendChild(R.el("b", null, (R.en && b ? b[0] : g ? g.name : b[0])));
          li.appendChild(a); li.appendChild(document.createTextNode(": "));
          var sp = R.el("span", null, R.en && b ? b[1] : g ? g.simple : b[1]);
          if (R.en && !b) { sp.lang = "ar"; sp.dir = "rtl"; }
          li.appendChild(sp); ul.appendChild(li);
        });
      };
      fill(null);
      box.appendChild(R.el("h4", null, L("مصطلحات (من قاموس رادار)", "Terms (from the Radar dictionary)"))); box.appendChild(ul);
      R.glossary().then(fill, function () {});
    }
    box.appendChild(R.el("p", "d-note", L("مكتوب من حقائق هذا السجل بقواعد ثابتة، وليس من نموذج لغوي.", "Written from this record's facts with fixed rules, not by a language model.")));
  }
  function renderTimeline(box, tl) {
    box.textContent = "";
    tl = Array.isArray(tl) ? tl : [];
    if (!tl.length) { box.appendChild(R.el("p", "d-note", L("لا توجد تواريخ مؤكدة لهذه الثغرة في بياناتنا.", "No confirmed dates for this one in our data."))); return; }
    var ol = R.el("ol", "d-tl"), today = new Date().toISOString().slice(0, 10);
    tl.forEach(function (e) {
      if (!Array.isArray(e)) return;
      var li = R.el("li", e[0] > today ? "future" : null), t = R.el("time", null, R.fmtDate(e[0]) || e[0]); t.dateTime = e[0];
      li.appendChild(t); li.appendChild(R.el("span", null, String(R.en ? e[2] : e[1]))); ol.appendChild(li);
    });
    box.appendChild(ol);
  }
  // [UX] lessons that explain a vulnerability, from the terms of its beginner layer (Radar Learn)
  function renderLessons(box, sm) {
    var ts = sm && Array.isArray(sm.terms) ? sm.terms : [];
    if (!ts.length) return;
    R.glossary().then(function (gl) {
      var idx = R.learnIndex || {}, by = {}, seen = [];
      (idx.lessons || []).forEach(function (l) { by[l.slug] = l; });
      ts.slice().sort(function (a, b) { return (a === "cve") - (b === "cve"); }).forEach(function (t) { var g = gl[t], sl = g && g.lesson; if (sl && by[sl] && seen.indexOf(sl) < 0) seen.push(sl); });
      if (!seen.length) return;
      box.appendChild(R.el("h4", null, L("تعلّم أكثر", "Learn more")));
      var ul = R.el("ul", "v-learn");
      seen.slice(0, 3).forEach(function (sl) {
        var l = by[sl], li = R.el("li"), a = R.el("a"); a.href = "learn/" + sl + ".html";
        a.appendChild(R.el("b", null, R.en && l.title_en ? l.title_en : l.title)); if (!R.en) a.appendChild(R.el("span", null, l.goal));
        li.appendChild(a); ul.appendChild(li);
      });
      box.appendChild(ul);
    }, function () {});
  }
  function renderRelated(box, rel, sm) {
    box.textContent = "";
    rel = Array.isArray(rel) ? rel : [];
    if (!rel.length) { box.appendChild(R.el("p", "d-note", L("لا يوجد في بياناتنا ما يطابق هذا المنتج أو الرقم بعد.", "Nothing in our data matches this product or CVE yet."))); renderLessons(box, sm); return; }
    var ul = R.el("ul", "d-rel");
    rel.forEach(function (x) {
      var li = R.el("li");
      var kind = x.t === "vul" ? L("نفس المنتج", "Same product") : x.t === "upd" ? L("تحديث يصلحها", "Update that fixes it") : L("خبر ذو صلة", "Related news");
      li.appendChild(R.el("span", "d-rk", kind));
      if (x.t === "vul") {
        var a = R.el("a"); a.appendChild(R.el("bdi", null, String(x.id))); a.href = "#v=" + encodeURIComponent(x.id);
        var target = R.items && R.items.filter(function (i) { return i.id === x.id; })[0];
        if (target) a.onclick = function (e) { e.preventDefault(); R.openDetail(target); };
        else a.href = (location.pathname.indexOf("/v/") >= 0 ? "../" : "") + "index.html#v=" + encodeURIComponent(x.id);
        li.appendChild(a);
        if (typeof x.score === "number") li.appendChild(R.el("small", null, " CVSS " + x.score.toFixed(1) + (x.kev ? L("، ثبت استغلالها", ", exploited") : "")));
      } else {
        var u = R.safeUrl(x.link), b = R.el(u ? "a" : "span", null, String(x.title || "")); if (u) R.link(b, u); b.setAttribute("dir", "auto"); li.appendChild(b);
      }
      ul.appendChild(li);
    });
    box.appendChild(ul);
    renderLessons(box, sm);
  }

  // ---------- [UX] Fix evidence: only what a specific source states (vendor bulletin, or NVD reference tagged Patch/Mitigation)
  function renderFix(note, dl, it, fi) {
    fi = fi && typeof fi === "object" ? fi : {};
    dl.textContent = "";
    function ltr(s) { var b = R.el("bdi", null, s); b.setAttribute("dir", "ltr"); return b; }
    if (it.fix !== "unknown") {
      note.textContent = fi.src === "vendor"
        ? L("المصدر: نشرة أمنية رسمية من الشركة تذكر رقم هذه الثغرة ضمن ما أصلحته.", "Source: an official vendor security bulletin that lists this CVE among the fixed issues.")
        : it.fix === "workaround"
          ? L("المصدر: رابط موسوم «Mitigation» (تخفيف) في سجل NVD لهذه الثغرة.", "Source: a reference tagged “Mitigation” in this CVE's NVD record.")
          : L("المصدر: رابط موسوم «Patch» (إصلاح) في سجل NVD لهذه الثغرة.", "Source: a reference tagged “Patch” in this CVE's NVD record.");
      if (fi.vendor) fact(dl, L("الشركة المطورة", "Vendor"), ltr(fi.vendor + (fi.product ? " " + fi.product : "")));
      if (fi.affected) fact(dl, L("الإصدار المتأثر", "Affected version"), ltr(fi.affected));
      if (fi.fixed) fact(dl, L("الإصدار الذي يعالجها", "Fixed in"), ltr(fi.fixed));
      if (fi.date) fact(dl, L("تاريخ صدور التحديث", "Update released"), R.fmtDate(fi.date));
      var u = R.safeUrl(fi.url);
      if (u) { var a = R.link(R.el("a", null, fi.src === "vendor" ? L("نشرة الإصلاح الرسمية", "Official fix bulletin") : u.replace(/^https?:\/\//, "").slice(0, 60)), u); a.setAttribute("dir", "auto"); fact(dl, L("الرابط", "Link"), a); }
    }
    if (fi.checked) fact(dl, L("آخر تحقق من الحالة", "Status last checked"), R.fmtDate(fi.checked),
      L("آخر مرة راجع فيها الرادار سجل الثغرة في NVD", "When the radar last read this CVE's NVD record"));
    dl.hidden = !dl.children.length;
  }

  // ---------- [CTI] Risk breakdown: each factor, its weight, and the points it adds. Points of known factors sum to the score.
  var AV = { N: L("عبر الشبكة", "over the network"), A: L("من شبكة مجاورة", "from an adjacent network"), L: L("بوصول محلي", "with local access"), P: L("بوصول مادي", "with physical access") };
  function vecText(v) {
    var m = {}; String(v || "").split("/").forEach(function (p) { var kv = p.split(":"); if (kv.length === 2) m[kv[0]] = kv[1]; });
    if (!AV[m.AV]) return "";
    var s = L("الهجوم ", "attack ") + AV[m.AV];
    if (m.AV === "N" && m.PR === "N" && (m.UI === "N" || !m.UI)) s += L(" بلا صلاحيات ولا تفاعل من المستخدم", ", no privileges or user action needed");
    return s;
  }
  function renderRisk(box, it, x) {
    box.textContent = "";
    var f = x.risk_f, ev = x.risk_ev || {};
    if (it.risk == null || !f || typeof f !== "object") {
      box.appendChild(R.el("p", "d-note", it.risk == null ? L("ستُحسب حين تقيّمها NVD أو تُدرجها CISA.", "It will be computed once NVD scores it or CISA lists it.")
        : L("تفاصيل الحساب غير متوفرة في هذه النسخة من البيانات.", "Calculation details are not in this copy of the data.")));
      return;
    }
    function val(k) { var v = f[k]; return Array.isArray(v) && typeof v[0] === "number" ? v[0] : null; }
    function w(k) { var v = f[k]; return Array.isArray(v) && typeof v[1] === "number" ? v[1] : 0; }
    var keys = ["cvss", "exploitation", "exposure", "patch"], total = 0;
    keys.forEach(function (k) { if (val(k) != null) total += w(k); });
    var age = typeof ev.age_days === "number" ? ev.age_days : null;
    var rows = {
      cvss: [L("درجة CVSS", "CVSS score"), val("cvss") != null ? Number(it.score).toFixed(1) + L(" من 10", " of 10") : L("لم تُقيَّم بعد", "Not scored yet")],
      exploitation: [L("الاستغلال", "Exploitation"),
        ev.kev ? L("مؤكد: مدرجة في قائمة CISA", "Confirmed: listed by CISA")
          : ev.exploit === "nvd" ? L("غير مؤكد، لكن يوجد استغلال منشور: رابط موسوم «Exploit» في NVD", "Not confirmed, but a public exploit exists: a reference tagged “Exploit” in NVD")
          : ev.exploit === "cna" ? L("غير مؤكد، لكن يوجد استغلال منشور بحسب وصف الجهة المبلّغة", "Not confirmed, but a public exploit exists per the reporting organisation's description")
          : L("لا استغلال مؤكد ولا استغلال منشور معروف (لا يعني أنها آمنة)", "No confirmed exploitation and no known public exploit (does not make it safe)")],
      exposure: [L("العمر ونطاق التعرض", "Age and exposure"),
        [age != null ? (R.en ? "Published " + R.countL(age, null, ["day", "days"]) + " ago" : age === 0 ? "نُشرت اليوم" : "نُشرت قبل " + R.count(age, "يوم", "يومين", "أيام", "يوماً")) : "", vecText(x.vector)]
          .filter(Boolean).join(R.comma) || L("غير معروف", "Unknown")],
      patch: [L("إصلاح رسمي", "Official fix"), val("patch") === 0 ? L("يوجد رابط إصلاح في NVD (يخفض الأولوية)", "A fix is referenced in NVD (lowers priority)") : L("غير معروف", "Unknown")]
    };
    var tb = R.el("table", "risk-t"), th = R.el("tr");
    [L("العامل", "Factor"), L("القيمة", "Value"), L("الوزن", "Weight"), L("النقاط", "Points")].forEach(function (h) { var c = R.el("th", null, h); c.scope = "col"; th.appendChild(c); });
    var thead = R.el("thead"); thead.appendChild(th); tb.appendChild(thead);
    var tbody = R.el("tbody");
    keys.forEach(function (k) {
      var v = val(k), tr = R.el("tr", v == null ? "off" : null);
      tr.appendChild(R.el("th", null, rows[k][0])).scope = "row";
      tr.appendChild(R.el("td", null, rows[k][1]));
      tr.appendChild(R.el("td", "num", w(k) + "%"));
      tr.appendChild(R.el("td", "num", v == null ? L("غير محسوب", "Not counted") : "+" + R.nf.format(Math.round(1000 * w(k) * v / total) / 10)));
      tbody.appendChild(tr);
    });
    tb.appendChild(tbody);
    var wrap = R.el("div", "risk-tw"); wrap.appendChild(tb); box.appendChild(wrap);
    box.appendChild(R.el("p", "d-note", L("العوامل غير المعروفة لا تُحسب ضدها ولا لها: تُستبعد من الوزن الكلي (", "Unknown factors count neither for nor against: they are left out of the total weight (")
      + total + L("% هنا). المعادلة كاملة في صفحة «عن المشروع».", "% here). The full formula is on the About page.")));
    // Recommended action: fixed rules tied to the facts above, not generated text
    var act = R.el("div", "notice d-act"); act.style.setProperty("--c", "var(--s-" + it.riskLevel + ")");
    act.appendChild(R.el("b", null, L("الإجراء المقترح", "Recommended action")));
    var acts = [];
    if (it.kev) acts.push(L("أولوية قصوى: ثبت أن المهاجمين يستغلونها. طبّق الإجراء الذي تطلبه CISA", "Top priority: attackers are exploiting it. Apply the action CISA requires")
      + (x.kev_due ? L(" قبل ", " by ") + R.fmtDate(x.kev_due) : "") + ".");
    else if (ev.exploit) acts.push(L("افحص بسرعة إن كان المنتج مستخدماً عندك: توجد معلومات استغلال منشورة، فقد يُستغل قريباً.", "Check soon whether you use this product: exploit information is public, so exploitation may follow."));
    if (ev.patch) acts.push(L("يوجد إصلاح رسمي مرجعه في NVD: طبّقه من رابط الشركة أدناه.", "An official fix is referenced in NVD: apply it from the vendor link below."));
    if (!it.kev && !ev.exploit) acts.push(it.riskLevel === "medium"
      ? L("تابعها ضمن دورة التحديثات المعتادة، وطبّق التحديث الرسمي حين يصدر.", "Handle it in your regular patch cycle and apply the official update when available.")
      : L("أولوية منخفضة الآن: راقبها، وأعد تقييمها إن ظهرت معلومات استغلال.", "Low priority for now: keep watching and reassess if exploit information appears."));
    var ul = R.el("ul"); acts.forEach(function (a) { ul.appendChild(R.el("li", null, a)); }); act.appendChild(ul);
    box.appendChild(act);
    // Official vendor links tagged in NVD (patch / advisory / mitigation). Exploit-code links are not linked from here.
    var refs = Array.isArray(x.refs) ? x.refs : [], shown = 0, rl = R.el("ul", "d-refs");
    refs.forEach(function (r) {
      var t = (r && Array.isArray(r.t)) ? r.t : [], u = r && R.safeUrl(r.u);
      if (!u || shown >= 6) return;
      var kind = t.indexOf("Patch") >= 0 ? L("إصلاح", "Patch") : t.indexOf("Vendor Advisory") >= 0 ? L("نشرة الشركة", "Vendor advisory") : t.indexOf("Mitigation") >= 0 ? L("تخفيف", "Mitigation") : null;
      if (!kind) return;
      var li = R.el("li"); li.appendChild(R.el("span", "pill", kind));
      var a = R.link(R.el("a", null, u.replace(/^https?:\/\//, "").slice(0, 70)), u); a.setAttribute("dir", "ltr"); li.appendChild(a);
      rl.appendChild(li); shown++;
    });
    if (shown) { box.appendChild(R.el("h4", null, L("روابط رسمية من NVD", "Official links from NVD"))); box.appendChild(rl); }
  }
  R.closeDetail = function () { if (dlg && dlg.open) closeDlg(); };
  // فتح التفاصيل من رابط مشارَك (#v=CVE-...)
  R.openFromHash = function (byId) {
    var v = R.hashParams().get("v");
    if (v && byId[v] && byId[v].type === "vul") { R.openDetail(byId[v]); return true; }
    return false;
  };

  // ---------- تقرير للطباعة أو الحفظ PDF
  // نبني نسخة مطبوعة من النتائج المعروضة ثم نفتح نافذة الطباعة: «حفظ كـ PDF» فيها يحفظ الخط العربي كما هو
  // (مكتبات PDF في JavaScript تفكك الحروف العربية، والمتصفح يرسمها صحيحة)
  R.printReport = function (list, meta) {
    meta = meta || {};
    var MAX = 500, now = Date.now(), rows = list.slice(0, MAX);
    var old = R.$("print-report"); if (old) old.remove();
    var rep = R.el("div"); rep.id = "print-report"; rep.setAttribute("aria-hidden", "true");
    var head = R.el("header", "pr-head");
    var brand = R.el("div", "pr-brand");
    var logo = R.svg("svg", { viewBox: "0 0 32 32", width: 34, height: 34 });
    logo.appendChild(R.svg("circle", { cx: 16, cy: 16, r: 15, fill: "#0A1428" }));
    logo.appendChild(R.svg("circle", { cx: 16, cy: 16, r: 9, fill: "none", stroke: "#C9A063", "stroke-width": 1.2 }));
    logo.appendChild(R.svg("path", { d: "M16 16 L16 1 A15 15 0 0 1 29 8.5 Z", fill: "#C9A063", opacity: ".6" }));
    brand.appendChild(logo);
    var bt = R.el("div"); bt.appendChild(R.el("b", null, L("رادار التقنية", "Tech Radar"))); bt.appendChild(R.el("span", null, meta.title || L("تقرير الثغرات الأمنية", "Security vulnerability report")));
    brand.appendChild(bt); head.appendChild(brand);
    var info = R.el("dl", "pr-info");
    function row(k, v) { var d = R.el("div"); d.appendChild(R.el("dt", null, k)); d.appendChild(R.el("dd", null, v)); info.appendChild(d); }
    row(L("تاريخ إنشاء التقرير", "Report generated"), R.dateF.format(now) + L("، الساعة ", ", ") + R.timeF.format(now));
    if (meta.genAt) row(L("آخر تحديث للبيانات", "Data last updated"), R.dateF.format(meta.genAt) + L("، الساعة ", ", ") + R.timeF.format(meta.genAt));
    row(L("نطاق التقرير", "Scope"), meta.scope || L("كل ما في الموقع", "Everything on the site"));
    row(L("عدد العناصر", "Items"), R.nf.format(list.length) + (list.length > MAX ? L(" (أول ", " (first ") + MAX + L(" في هذا التقرير)", " in this report)") : ""));
    head.appendChild(info); rep.appendChild(head);

    // ملخص المستويات: الخطورة والاستغلال منفصلان
    var vul = rows.filter(function (it) { return it.type === "vul"; });
    if (vul.length) {
      var sum = R.el("ul", "pr-sum");
      R.SEV_ORDER.forEach(function (s) {
        var n = vul.filter(function (it) { return R.sevOf(it) === s; }).length;
        if (!n) return;
        var li = R.el("li"); li.style.setProperty("--c", "var(--p-" + s + ")");
        li.appendChild(R.el("b", null, R.nf.format(n))); li.appendChild(R.el("span", null, R.SEV[s])); sum.appendChild(li);
      });
      var k = vul.filter(function (it) { return it.kev; }).length;
      var lk = R.el("li", "kev"); lk.appendChild(R.el("b", null, R.nf.format(k))); lk.appendChild(R.el("span", null, L("ثبت استغلالها (CISA)", "Known exploited (CISA)"))); sum.appendChild(lk);
      rep.appendChild(sum);
    }

    var tb = R.el("table", "pr-table"), th = R.el("thead"), tr = R.el("tr");
    [L("#", "#"), L("العنصر", "Item"), L("المنتج المتأثر", "Affected product"), "CVSS", L("الخطورة", "Severity"), L("درجة الخطر", "Risk"), L("الاستغلال", "Exploitation"), L("الإصلاح", "Fix"), L("التاريخ", "Date"), L("رابط المصدر", "Source link")]
      .forEach(function (h) { tr.appendChild(R.el("th", null, h)); });
    th.appendChild(tr); tb.appendChild(th);
    var body = R.el("tbody");
    rows.forEach(function (it, i) {
      var sv = R.sevOf(it), cv = R.splitCve(it), r = R.el("tr");
      r.appendChild(R.el("td", "n", R.nf.format(i + 1)));
      var c = R.el("td", "it");
      if (cv.id) c.appendChild(R.el("b", "cve", cv.id)); else c.appendChild(R.el("b", null, R.TYPES[it.type]));
      var t = R.el("span", "t", cv.rest || it.title); t.setAttribute("dir", "auto"); c.appendChild(t);
      if (!R.en && it.summary && it.sumSrc === "llm") { var s2 = R.el("span", "s", "ملخص آلي: " + it.summary); c.appendChild(s2); }
      r.appendChild(c);
      r.appendChild(R.el("td", null, it.type === "vul" ? R.sysName(it.system) : "—"));
      r.appendChild(R.el("td", "num", it.score != null ? Number(it.score).toFixed(1) : "—"));
      var sc = R.el("td"); if (sv) { var p = R.el("span", "pill", R.SEV[sv]); p.style.setProperty("--c", "var(--p-" + sv + ")"); sc.appendChild(p); } else sc.textContent = "—";
      r.appendChild(sc);
      r.appendChild(R.el("td", "num", it.type !== "vul" ? "—" : it.risk != null ? it.risk + " · " + R.RISK[it.riskLevel] : R.RISK.unknown));
      r.appendChild(R.el("td", it.kev ? "kev" : "muted", it.type !== "vul" ? "—" : R.EXPL[it.expl][1]));
      r.appendChild(R.el("td", "muted", it.type !== "vul" ? "—" : R.FIX[it.fix][1]));
      r.appendChild(R.el("td", "num", R.fmtDate(it.date) || "—"));
      var u = it.type === "vul" ? "https://nvd.nist.gov/vuln/detail/" + encodeURIComponent(cv.id || it.id) : R.safeUrl(it.link);
      var lc = R.el("td", "url"); if (u) { var a = R.el("a", null, u.replace(/^https?:\/\//, "")); a.href = u; lc.appendChild(a); } r.appendChild(lc);
      body.appendChild(r);
    });
    tb.appendChild(body); rep.appendChild(tb);
    rep.appendChild(R.el("p", "pr-note", L("درجات CVSS منقولة من قاعدة NVD الأمريكية، وحالة الاستغلال من قائمة وكالة CISA. الخطورة والاستغلال أمران منفصلان. درجة الخطر (من 100) أولوية تصرف يحسبها الرادار بمعادلة منشورة في صفحة «عن المشروع». الملخصات العربية يكتبها نموذج آلي وقد تخطئ، والمرجع هو رابط المصدر.",
      "CVSS scores come from the US NVD database and exploitation status from CISA's list; severity and exploitation are separate facts. The risk score (out of 100) is a priority computed by the radar with a formula published on the About page. Arabic summaries are machine-written and can be wrong; the source link is the reference.")));
    rep.appendChild(R.el("p", "pr-note", "nfalqhtan-hue.github.io/radar"));
    document.body.appendChild(rep);
    R.closeDetail();
    var t0 = document.title;
    document.title = (R.en ? "tech-radar-report-" : "تقرير-رادار-التقنية-") + new Date(now).toISOString().slice(0, 10);
    var restore = function () { document.title = t0; window.removeEventListener("afterprint", restore); };
    window.addEventListener("afterprint", restore);
    // print() ينتظر حتى تُغلق نافذة الطباعة في المتصفحات الحديثة، فنعيد العنوان بعدها (و afterprint احتياط)
    setTimeout(function () { window.print(); restore(); }, 50);
  };

  // ---------- رسالة خطأ موحدة مع زر إعادة المحاولة
  R.errorNotice = function (box, err, retry) {
    try { console.warn("radar:", err); } catch (e) {}
    box.textContent = "";
    var n = R.el("div", "notice error"); n.setAttribute("role", "alert");
    n.appendChild(R.el("b", null, L("تعذّر تحميل البيانات", "Could not load the data")));
    var local = location.protocol === "file:";
    n.appendChild(R.el("p", null, local
      ? L("فتحت الصفحة كملف من جهازك، والمتصفح يمنع قراءة البيانات بهذه الطريقة. شغّلها عبر خادم محلي (python -m http.server داخل مجلد site).",
          "You opened the page as a local file, and the browser blocks reading data that way. Serve it locally (python -m http.server inside the site folder).")
      : (String(err && err.message) === "bad-format"
        ? L("ملف البيانات وصل بصيغة غير متوقعة. سيُصلَح مع التحديث القادم.", "The data file arrived in an unexpected format. The next update should fix it.")
        : L("تحقق من اتصالك بالإنترنت ثم أعد المحاولة.", "Check your internet connection, then try again."))));
    if (retry && !local) {
      var b = R.el("button", "btn", L("أعد المحاولة", "Try again")); b.type = "button";
      b.onclick = retry; n.appendChild(b);
    }
    box.appendChild(n);
  };

  // ---------- [UX] Static vulnerability pages: explanation level, recently viewed
  (function staticVulnPage() {
    var cve = document.documentElement.getAttribute("data-vuln"); if (!cve) return;
    R.applyLevel(document);
    var t = document.querySelector(".v-title"); R.recent.add(cve, cve + " " + (t ? t.textContent : ""));
  })();

  // ---------- [UX] Save and share buttons on generated pages (vulnerability and weekly report pages)
  (function pageActions() {
    document.querySelectorAll("[data-share]").forEach(function (b) {
      b.addEventListener("click", function () { var c = document.querySelector('link[rel="canonical"]'); R.share(c ? c.href : location.href, document.title, b); });
    });
    document.querySelectorAll("[data-save]").forEach(function (b) {
      var id = b.getAttribute("data-save"); if (!/^CVE-\d{4}-\d{4,}$/.test(id)) { b.hidden = true; return; }
      function paint() { var on = R.saved.has(id); b.textContent = on ? L("محفوظة ✓ (إزالة)", "Saved ✓ (remove)") : L("احفظها للرجوع إليها", "Save for later"); b.setAttribute("aria-pressed", String(on)); }
      b.addEventListener("click", function () { R.saved.toggle(id); paint(); }); paint();
    });
  })();

  // ---------- [UX] "More" menu in the nav: a <details> element (works without JS). While open, the panel is moved to
  // <body> and placed with fixed positioning: inside the nav it was clipped by the nav's horizontal scroll on phones and
  // covered by later page content (the top bar is its own layer for view transitions). It closes on Esc, outside clicks,
  // page scroll, link clicks and when focus leaves it; Tab or Arrow Down from "More" moves into the list.
  (function navMore() {
    var dm = document.querySelector(".nav-more"); if (!dm) return;
    var menu = dm.querySelector(".nav-more-menu"), sum = dm.querySelector("summary");
    menu.id = menu.id || "nav-more-menu"; sum.setAttribute("aria-controls", menu.id);
    function place() {
      var r = sum.getBoundingClientRect(), w = Math.min(240, innerWidth - 24);
      var x = R.en ? r.left : r.right - w;
      menu.style.top = (r.bottom + 8) + "px"; menu.style.left = Math.max(12, Math.min(x, innerWidth - w - 12)) + "px"; menu.style.width = w + "px";
    }
    function close(focusSum) { if (dm.open) dm.open = false; if (focusSum) sum.focus(); }
    dm.addEventListener("toggle", function () {
      sum.setAttribute("aria-expanded", String(dm.open));
      if (dm.open) { document.body.appendChild(menu); menu.classList.add("nav-more-menu--out"); place(); }
      else if (menu.parentNode !== dm) { menu.classList.remove("nav-more-menu--out"); dm.appendChild(menu); }
    });
    window.addEventListener("resize", function () { if (dm.open) place(); });
    window.addEventListener("scroll", function () { close(false); }, { passive: true });
    document.addEventListener("click", function (e) { if (dm.open && !dm.contains(e.target) && !menu.contains(e.target)) close(false); });
    document.addEventListener("keydown", function (e) { if (e.key === "Escape" && dm.open) close(true); });
    sum.addEventListener("keydown", function (e) {
      if (dm.open && ((e.key === "Tab" && !e.shiftKey) || e.key === "ArrowDown")) { var f = menu.querySelector("a"); if (f) { e.preventDefault(); f.focus(); } }
    });
    menu.addEventListener("keydown", function (e) {
      var ls = [].slice.call(menu.querySelectorAll("a")), i = ls.indexOf(document.activeElement);
      if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); ls[(i + (e.key === "ArrowDown" ? 1 : ls.length - 1)) % ls.length].focus(); }
      else if (e.key === "Tab" && ((e.shiftKey && i === 0) || (!e.shiftKey && i === ls.length - 1))) { e.preventDefault(); close(true); }
    });
    menu.addEventListener("focusout", function (e) { if (dm.open && e.relatedTarget && !menu.contains(e.relatedTarget) && e.relatedTarget !== sum) close(false); });
    menu.addEventListener("click", function (e) { if (e.target.closest("a")) close(false); });
  })();

  // ---------- [UX] Faster page changes: prefetch a site page when the pointer rests on its link (or it gets focus),
  // once per page. Same-origin only, so the Content Security Policy is unchanged.
  (function prefetch() {
    var done = {};
    function go(e) {
      var a = e.target.closest && e.target.closest("a[href]"); if (!a || a.target === "_blank") return;
      var u; try { u = new URL(a.href, location.href); } catch (x) { return; }
      if (u.origin !== location.origin || u.pathname === location.pathname || done[u.pathname] || !/\.html$|\/$/.test(u.pathname)) return;
      done[u.pathname] = 1;
      var l = document.createElement("link"); l.rel = "prefetch"; l.href = u.pathname; document.head.appendChild(l);
    }
    document.addEventListener("pointerover", go, { passive: true });
    document.addEventListener("focusin", go);
    document.addEventListener("click", function (e) {
      var a = e.target.closest && e.target.closest(".nav a[href]");
      if (a && !e.defaultPrevented && !e.ctrlKey && !e.metaKey) document.documentElement.classList.add("r-leaving");
    });
    window.addEventListener("pageshow", function () { document.documentElement.classList.remove("r-leaving"); });
  })();

  // ---------- [UX] Floating "sections" button, on every page. Drag it anywhere (the spot is remembered in this browser);
  // a tap opens a small menu of the content types. Picking one shows that type on the home page and closes the menu;
  // the button stays. On the home page the list is filtered in place, elsewhere it goes to index.html#type=...
  (function sectionsFab() {
    if (document.documentElement.hasAttribute("data-nofab")) return;
    var home = (document.querySelector(".brand") || {}).href || "index.html";
    home = home.replace(/[#?].*$/, "");
    var wrap = R.el("div", "fab-wrap");
    var btn = R.el("button", "fab"); btn.type = "button";
    btn.setAttribute("aria-haspopup", "true"); btn.setAttribute("aria-expanded", "false");
    btn.setAttribute("aria-label", L("الأقسام: اختر نوع المحتوى (يمكن سحب الزر)", "Sections: pick a content type (you can drag this button)"));
    var ic = btn.appendChild(R.svg("svg", { width: 22, height: 22, viewBox: "0 0 24 24", "aria-hidden": "true" }));
    [["4", "4"], ["14", "4"], ["4", "14"], ["14", "14"]].forEach(function (p) { ic.appendChild(R.svg("rect", { x: p[0], y: p[1], width: 6, height: 6, rx: 1.6 })); });
    var menu = R.el("div", "fab-menu"); menu.hidden = true; menu.setAttribute("role", "menu");
    menu.setAttribute("aria-label", L("الأقسام", "Sections"));
    wrap.appendChild(menu); wrap.appendChild(btn);
    function items() {
      menu.textContent = "";
      menu.appendChild(R.el("p", "fab-h", L("اعرض", "Show")));
      [""].concat(R.TYPE_ORDER).forEach(function (t) {
        var n = R.typeCounts ? R.typeCounts[t] || 0 : null;
        if (R.typeCounts && t && !n) return;            // on the home page, hide types with nothing to show now
        var a = R.el("a", "fab-item"); a.setAttribute("role", "menuitem");
        a.href = home + (t ? "#type=" + t : "#main");
        if (R.currentType != null && R.currentType === t) a.setAttribute("aria-current", "true");
        a.appendChild(R.el("span", null, t ? R.TYPES[t] : L("الكل", "Everything")));
        if (n != null) a.appendChild(R.el("span", "n", R.nf.format(n)));
        a.onclick = function (e) {
          close(false);
          if (R.onPickType) { e.preventDefault(); R.onPickType(t); }
        };
        menu.appendChild(a);
      });
    }
    function open() { items(); menu.hidden = false; btn.setAttribute("aria-expanded", "true"); wrap.classList.add("open"); place(); var f = menu.querySelector("a"); if (f) f.focus({ preventScroll: true }); }
    function close(focus) { menu.hidden = true; btn.setAttribute("aria-expanded", "false"); wrap.classList.remove("open"); if (focus) btn.focus({ preventScroll: true }); }
    // position: saved as fractions of the viewport so it survives resizing; default bottom corner on the reading-start side
    var pos = null;
    try { pos = JSON.parse(R.store("radar-fab") || "null"); } catch (e) {}
    function place() {
      var w = innerWidth, h = innerHeight, s = 52, m = 10;
      var x = pos ? pos.x * w : (R.en ? m + 8 : w - s - m - 8), y = pos ? pos.y * h : h - s - 90;
      x = Math.min(Math.max(x, m), w - s - m); y = Math.min(Math.max(y, m), h - s - m);
      wrap.style.left = x + "px"; wrap.style.top = y + "px";
      // open the menu toward the roomier side
      wrap.classList.toggle("up", y > h / 2); wrap.classList.toggle("left", x > w / 2);
    }
    var drag = null;
    btn.addEventListener("pointerdown", function (e) {
      if (e.button) return;
      drag = { id: e.pointerId, sx: e.clientX, sy: e.clientY, ox: wrap.offsetLeft, oy: wrap.offsetTop, moved: false };
      btn.setPointerCapture(e.pointerId);
    });
    btn.addEventListener("pointermove", function (e) {
      if (!drag || e.pointerId !== drag.id) return;
      var dx = e.clientX - drag.sx, dy = e.clientY - drag.sy;
      if (!drag.moved && Math.abs(dx) + Math.abs(dy) < 6) return;
      if (!drag.moved) { drag.moved = true; close(false); wrap.classList.add("dragging"); }
      pos = { x: (drag.ox + dx) / innerWidth, y: (drag.oy + dy) / innerHeight }; place();
    });
    function endDrag(e) {
      if (!drag || e.pointerId !== drag.id) return;
      var moved = drag.moved; drag = null; wrap.classList.remove("dragging");
      if (moved) { R.store("radar-fab", JSON.stringify(pos)); btn.dataset.justDragged = "1"; setTimeout(function () { delete btn.dataset.justDragged; }, 0); }
    }
    btn.addEventListener("pointerup", endDrag); btn.addEventListener("pointercancel", endDrag);
    btn.addEventListener("click", function () { if (btn.dataset.justDragged) return; if (menu.hidden) open(); else close(true); });
    // keyboard: arrows move the button (Shift for bigger steps), Esc closes the menu
    btn.addEventListener("keydown", function (e) {
      var k = { ArrowUp: [0, -1], ArrowDown: [0, 1], ArrowLeft: [-1, 0], ArrowRight: [1, 0] }[e.key]; if (!k) return;
      e.preventDefault(); var st = e.shiftKey ? 60 : 16;
      pos = { x: (wrap.offsetLeft + k[0] * st) / innerWidth, y: (wrap.offsetTop + k[1] * st) / innerHeight }; place(); R.store("radar-fab", JSON.stringify(pos));
    });
    document.addEventListener("keydown", function (e) { if (e.key === "Escape" && !menu.hidden) close(true); });
    document.addEventListener("pointerdown", function (e) { if (!menu.hidden && !wrap.contains(e.target)) close(false); });
    window.addEventListener("resize", place);
    // on phones the button floats over the text, so it steps aside while the reader scrolls down and comes back on
    // scrolling up, near the top or at the end of the page (never while its menu is open)
    var narrow = matchMedia("(max-width: 760px)"), lastY = scrollY, tick = 0;
    addEventListener("scroll", function () {
      if (tick) return;
      tick = requestAnimationFrame(function () {
        tick = 0; var y = scrollY, dy = y - lastY;
        if (Math.abs(dy) < 8) return;
        var end = y + innerHeight >= document.documentElement.scrollHeight - 40;
        wrap.classList.toggle("away", narrow.matches && menu.hidden && dy > 0 && y > 120 && !end);
        lastY = y;
      });
    }, { passive: true });
    btn.addEventListener("focus", function () { wrap.classList.remove("away"); });
    document.body.appendChild(wrap); requestAnimationFrame(place);   // [SPEED] reading the window size here forced an extra layout of the whole page
  })();

  // ---------- [UX] Intro: radar rings, one sweep, a few blips, the name and the motto. About 2 seconds, once per browser
  // session, never with reduced motion or on a shared link to a vulnerability. Pure SVG + CSS; data keeps loading underneath.
  (function intro() {
    var seen = null;
    try { seen = sessionStorage.getItem("radar-intro"); sessionStorage.setItem("radar-intro", "1"); } catch (e) { return; }
    if (seen || R.reduced || document.documentElement.hasAttribute("data-nointro") || /(^|[#&])v=/.test(location.hash) || /bot|crawl|spider|headless/i.test(navigator.userAgent)) return;
    var ov = R.el("div", "r-intro"); ov.setAttribute("role", "dialog"); ov.setAttribute("aria-label", L("مقدمة رادار التقنية", "Tech Radar intro"));
    var s = R.svg("svg", { viewBox: "-120 -120 240 240", "class": "r-intro-radar", "aria-hidden": "true" });
    [36, 70, 104].forEach(function (r, i) { var c = R.svg("circle", { r: r, "class": "i-ring" }); c.style.animationDelay = (i * 0.12) + "s"; s.appendChild(c); });
    var sw = R.svg("g", { "class": "i-sweep" });
    sw.appendChild(R.svg("path", { d: "M0 0 L0 -104 A104 104 0 0 1 73.5 -73.5 Z", "class": "i-beam" }));
    sw.appendChild(R.svg("line", { x1: 0, y1: 0, x2: 0, y2: -104, "class": "i-edge" }));
    s.appendChild(sw);
    [[58, -40, 0.55, "#FF6B66"], [-62, 28, 0.85, "#E8C547"], [24, 66, 1.05, "#5FCB8D"], [-30, -78, 1.25, "#D7AE6E"]].forEach(function (b) {
      var c = R.svg("circle", { cx: b[0], cy: b[1], r: 3.4, fill: b[3], "class": "i-blip" }); c.style.animationDelay = b[2] + "s"; s.appendChild(c);
    });
    s.appendChild(R.svg("circle", { r: 3, "class": "i-core" }));
    ov.appendChild(s);
    var tx = R.el("div", "r-intro-text");
    tx.appendChild(R.el("b", null, L("رادار التقنية", "Tech Radar")));
    tx.appendChild(R.el("span", null, L("عينك على التهديدات، وآخر مستجدات التقنية", "Your eye on threats, and the latest in tech")));
    ov.appendChild(tx);
    var skip = R.el("button", "r-intro-skip", L("تخطي المقدمة", "Skip intro")); skip.type = "button"; ov.appendChild(skip);
    var done = false, prev = document.activeElement;
    function end() {
      if (done) return; done = true;
      ov.classList.add("out");
      document.removeEventListener("keydown", onKey);
      setTimeout(function () { ov.remove(); document.documentElement.classList.remove("r-intro-on"); if (prev && prev.focus) try { prev.focus({ preventScroll: true }); } catch (e) {} }, 380);
    }
    function onKey(e) { if (e.key === "Escape" || e.key === "Enter" || e.key === " ") end(); }
    skip.onclick = end; ov.addEventListener("click", end); document.addEventListener("keydown", onKey);
    document.documentElement.classList.add("r-intro-on");
    document.body.appendChild(ov);
    skip.focus({ preventScroll: true });
    setTimeout(end, 2100);
  })();

  // ---------- Visit counter (GoatCounter, account "mr7con"): one image request per page view. No cookies, no script from
  // a third party, nothing stored in the browser except the team's opt-out flag. It sends only the page path, its title, the referring site and the
  // screen width. Skipped outside the published site (local testing) and when the browser asks not to be tracked.
  // The team's own browsers and phones opt out once with the link ...#nocount (and back in with ...#count); the choice is
  // kept in this browser. The query string (?utm_source=tiktok etc.) is sent so GoatCounter can tell which platform's link
  // brought the visit (it reads ref, utm_source and utm_campaign from it).
  try {
    var ch = location.hash;
    if (ch === "#nocount" || ch === "#count") {
      if (ch === "#nocount") R.store("radar-nocount", "1"); else try { localStorage.removeItem("radar-nocount"); } catch (e) {}
      try { history.replaceState(null, "", location.pathname + location.search); } catch (e) {}
      var nt = R.el("div", null, ch === "#nocount" ? L("تم: زياراتك من هذا المتصفح ما تنحسب في العدّاد.", "Done: your visits from this browser are no longer counted.")
        : L("تم: زياراتك من هذا المتصفح ترجع تنحسب.", "Done: your visits from this browser are counted again."));
      nt.setAttribute("role", "status");
      nt.style.cssText = "position:fixed;z-index:99;top:14px;left:50%;transform:translateX(-50%);background:#0A1428;color:#E6EAF2;border:1px solid #C9A063;border-radius:10px;padding:10px 16px;font-weight:600;box-shadow:0 6px 20px rgba(0,0,0,.3)";
      document.body.appendChild(nt); setTimeout(function () { nt.remove(); }, 5000);
    }
    if (location.hostname === "nfalqhtan-hue.github.io" && navigator.doNotTrack !== "1" && R.store("radar-nocount") !== "1") {
      var cq = new URLSearchParams();
      cq.set("p", location.pathname); cq.set("t", document.title);
      if (location.search) cq.set("q", location.search);
      if (document.referrer && document.referrer.indexOf(location.origin) !== 0) cq.set("r", document.referrer);
      cq.set("s", String(screen.width)); cq.set("rnd", Math.random().toString(36).slice(2));
      var px = new Image(); px.referrerPolicy = "strict-origin-when-cross-origin";
      px.src = "https://mr7con.goatcounter.com/count?" + cq.toString();
    }
  } catch (e) {}
})();
