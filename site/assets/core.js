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
  // The headline a reader sees: Arabic (written from the record's facts, or edited for news) on the Arabic site, the original one in English.
  R.titleOf = function (it) { return !R.en && it.titleAr ? it.titleAr : R.splitCve(it).rest || it.title; };
  // dir="auto" follows the first letter, so an Arabic headline that opens with a product name ("Apple …") would be laid out left to right
  R.dirOf = function (s) { return /[\u0600-\u06ff]/.test(s || "") ? "rtl" : "ltr"; };
  // The Arabic summary, or "" when there is none fit to show. Sources: rules (from the facts), edited or llm (news).
  R.sumOf = function (it) { return !R.en && it.summary && ({ rules: 1, edited: 1, llm: 1 })[it.sumSrc] ? it.summary : ""; };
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
    document.querySelectorAll("[data-en]").forEach(function (e) { e.textContent = e.getAttribute("data-en"); if (e.dir) e.dir = R.dirOf(e.textContent); });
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
      id: str(it.id, 64), type: R.TYPES[it.type] ? it.type : "gen", title: str(it.title, 300), titleAr: str(it.title_ar, 240), summary: str(it.summary, 1200),
      system: str(it.system, 200), source: str(it.source, 120), link: str(it.link, 600), date: str(it.date, 40),
      kev: it.kev === true, linkBad: it.link_bad === true,
      sumSrc: ({ rules: 1, edited: 1, llm: 1, template: 1, failed: 1, pending: 1 })[it.sum_src] ? it.sum_src : ""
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
  // One vulnerability: its small file (v/d/<last two digits>.json). The full file is used if it is already here, or if the small one is not.
  R.loadDetail = function (id) {
    var whole = function () { return R.loadDetails().then(function (all) { return all[id] || {}; }); };
    if (detailsP || !/^CVE-\d{4}-\d{4,}$/.test(id)) return whole();
    return fetch("v/d/" + id.slice(-2) + ".json", { cache: "no-cache" })
      .then(function (r) { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); })
      .then(function (d) { var x = d && d[id]; if (!x || typeof x !== "object") throw new Error("not there"); if (typeof x.text !== "string") x.text = ""; return x; })
      .catch(whole);
  };
  R.cisaUrl = function (id) { return "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + encodeURIComponent(id); };
  R.fmtDate = function (s) { var t = Date.parse(s); return t ? R.dateF.format(t) : ""; };
  // تاريخ العنصر: لعناصر قائمة CISA هو تاريخ إدراجها في القائمة لا تاريخ نشر الثغرة
  R.dateLabel = function (it) { return it.source === "CISA KEV" ? L("أُدرجت في قائمة CISA", "Added to CISA list") : L("تاريخ النشر", "Published"); };

  // ---------- The details window and the print report are in detail.js, loaded when first needed: a page opens without them.
  // That file replaces the functions below with the real ones.
  var DETAIL = ((document.currentScript || {}).src || "assets/core.js").replace("core.js", "detail.js"), detailP = null, wanted = null;
  R.needDetail = function () {
    if (!detailP) detailP = new Promise(function (ok, no) {
      var x = R.el("script"); x.src = DETAIL; x.onload = ok;
      x.onerror = function () { detailP = null; x.remove(); no(new Error("detail.js")); };
      document.head.appendChild(x);
    });
    return detailP;
  };
  // Pages with vulnerabilities fetch it quietly once everything visible is done, so the first click opens at once.
  R.warmDetail = function () {
    if (navigator.connection && navigator.connection.saveData) return;
    var idle = window.requestIdleCallback || function (f) { setTimeout(f, 1500); }, go = function () { idle(function () { R.needDetail().catch(function () {}); }); };
    if (document.readyState === "complete") go(); else window.addEventListener("load", go);
  };
  R.openDetail = function (it) {
    wanted = it;
    R.needDetail().then(function () { if (wanted === it) R.openDetail(it); },
      function () { if (wanted === it) location.href = it.page ? "v/" + encodeURIComponent(it.id) + ".html" : "https://nvd.nist.gov/vuln/detail/" + encodeURIComponent(it.id); });
  };
  R.closeDetail = function () { wanted = null; };
  R.printReport = function (list, meta) { R.needDetail().then(function () { R.printReport(list, meta); }, function () { window.print(); }); };
  // فتح التفاصيل من رابط مشارَك (#v=CVE-...)
  R.openFromHash = function (byId) {
    var v = R.hashParams().get("v");
    if (v && byId[v] && byId[v].type === "vul") { R.openDetail(byId[v]); return true; }
    return false;
  };
  // Radar Learn dictionary, loaded once on first use: {key: {name, simple, tech, lesson}}
  var glossaryP = null;
  R.glossary = function () {
    if (!glossaryP) glossaryP = fetch("learn/index.json").then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
      .then(function (d) { var m = {}; (d.terms || []).forEach(function (t) { if (t && t.key) m[t.key] = t; }); R.learnIndex = d; return m; })
      .catch(function (e) { glossaryP = null; throw e; });
    return glossaryP;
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
