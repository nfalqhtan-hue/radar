/* رادار التقنية: الصفحة الرئيسية (البحث، المؤشرات، «ما يحتاج انتباهك الآن»، الرادار، الخلاصة والتصفية) */
(function () {
  "use strict";
  var R = window.Radar, $ = R.$, el = R.el, svg = R.svg, nf = R.nf, L = R.L;
  var TYPES = R.TYPES, SEV = R.SEV, SEV_ORDER = R.SEV_ORDER, sevOf = R.sevOf, rank = R.rank;
  var PAGE = 20, WINDOW_H = 24, SWEEP_MS = 7000, NOW_N = 4;
  // فلتر التاريخ: حسب تاريخ النشر (ولعناصر قائمة CISA تاريخ إدراجها)
  var RANGES = [["", L("الكل", "Any time"), 0], ["24h", L("آخر 24 ساعة", "Last 24 hours"), 24], ["7d", L("آخر 7 أيام", "Last 7 days"), 168], ["30d", L("آخر 30 يوماً", "Last 30 days"), 720]];
  var SORTS = { "new": 1, old: 1, imp: 1, risk: 1 };
  // [UX] vulnerability status filters (exploitation and fix are separate facts) and personal lists kept in this browser
  var STATS = [["expl", L("ثبت استغلالها", "Known exploited"), function (it) { return it.expl === "confirmed"; }],
    ["poc", L("إثبات مفهوم علني", "Public proof of concept"), function (it) { return it.expl === "poc"; }],
    ["fixed", L("صدر لها إصلاح", "Fix released"), function (it) { return it.fix === "fixed"; }],
    ["work", L("يتوفر حل مؤقت", "Workaround available"), function (it) { return it.fix === "workaround"; }],
    ["nodata", L("لا تتوفر معلومات إصلاح كافية", "Not enough fix information"), function (it) { return it.fix === "unknown"; }]];
  var MINE = [["saved", L("المحفوظة", "Saved"), function (it) { return R.saved.has(it.id); }],
    ["patched", L("حدّثتُ المنتج لدي", "I updated the product"), function (it) { return R.patched.has(it.id); }],
    ["recent", L("شوهدت مؤخراً", "Recently viewed"), function (it) { return R.recent.has(it.id); }]];
  // Content tabs above the list. "news" covers every news type; the other two are single types.
  var KINDS = [["", L("الكل", "All")], ["vul", L("الثغرات", "Vulnerabilities")], ["news", L("الأخبار", "News")], ["upd", L("التحديثات", "Updates")]];
  function isNews(it) { return it.type !== "vul" && it.type !== "upd"; }
  function typeOk(it, t) { return !t || (t === "news" ? isNews(it) : it.type === t); }
  function pick(list, k) { return list.filter(function (x) { return x[0] === k; })[0]; }

  var all = [], byId = {}, det = null, genAt = null, lastVisit = null, topIds = {};
  var st = { type: "", sev: "", risk: "", stat: "", my: "", q: "", since: "", sort: "new", newOnly: false, all: false, shown: PAGE };
  // [UX] Focused view (default): a vulnerability is listed when it is known exploited, or scored with a known fix, or
  // scored critical / high. Unscored ones and medium / low ones with no known fix are hidden from the list (not deleted:
  // one click shows them, a CVE search always finds them, and the key figures still count everything).
  function worth(it) {
    if (it.type !== "vul" || it.kev) return true;
    if (it.severity === "unknown" || it.score == null) return false;
    return it.fix !== "unknown" || it.severity === "critical" || it.severity === "high";
  }
  function cveSearch() { return /^\s*cve-\d{4}-\d{3,}/i.test(st.q); }
  var FIRST_VISIT_H = 6;   // في أول زيارة لا يوجد «منذ آخر زيارة»، فيُعد جديداً ما وصل في آخر 6 ساعات
  function baseline() { return lastVisit || (genAt - FIRST_VISIT_H * 36e5); }
  function isNew(it) { return it.t > baseline(); }
  function ageH(it) { return (genAt - it.t) / 36e5; }
  // بالإنجليزية: عنوان ثغرات NVD هو أول 90 حرفاً من الوصف، فنجعل الجملة الأولى عنواناً والباقي نصاً بدل تكرار البداية مرتين
  function parts(it) {
    var cv = R.splitCve(it), title = cv.rest || it.title;
    if (!R.en) return { title: R.titleOf(it), body: R.sumOf(it) };
    var x = det && det[it.id], t = x && x.text ? x.text.trim() : "";
    var lead = (cv.raw || "").replace(/\s+$/, "");
    if (t && lead && t.indexOf(lead) === 0) {
      var i = t.indexOf(". ", Math.min(lead.length, 40));
      if (i > 0 && i < 260) { title = t.slice(0, i + 1); t = t.slice(i + 2); } else { title = t.length > 200 ? t.slice(0, 190).replace(/\s+\S*$/, "") + "…" : t; t = ""; }
    }
    if (t.length > 320) t = t.slice(0, 300).replace(/\s+\S*$/, "") + "…";
    return { title: title, body: t };
  }
  function hash(s) { var h = 2166136261; for (var i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return (h >>> 0) / 4294967296; }
  function scrollTo(node, block) { node.scrollIntoView({ behavior: R.reduced ? "auto" : "smooth", block: block || "start" }); }
  function filtering() { return !!(st.type || st.sev || st.risk || st.stat || st.my || st.q || st.since || st.newOnly); }

  // ---------- الحالة في الرابط (لمشاركة نتيجة بحث أو تصفية)
  function readHash() {
    var p = R.hashParams();
    st.type = TYPES[p.get("type")] || p.get("type") === "news" ? p.get("type") : "";
    st.sev = SEV[p.get("sev")] ? p.get("sev") : "";
    st.risk = R.RISK[p.get("r")] ? p.get("r") : "";
    st.stat = pick(STATS, p.get("st")) ? p.get("st") : p.get("sev") === "kev" ? "expl" : "";   // old links: sev=kev
    st.my = pick(MINE, p.get("my")) ? p.get("my") : "";
    st.q = (p.get("q") || "").replace(/[\u0000-\u001f<>]/g, "").slice(0, 80);
    st.since = RANGES.some(function (r) { return r[0] && r[0] === p.get("d"); }) ? p.get("d") : "";
    st.sort = SORTS[p.get("sort")] ? p.get("sort") : "new";
    st.newOnly = p.get("new") === "1";
    st.all = p.get("all") === "1";
    $("q").value = st.q;
  }
  function writeHash() {
    var p = new URLSearchParams();
    if (st.type) p.set("type", st.type);
    if (st.sev) p.set("sev", st.sev);
    if (st.risk) p.set("r", st.risk);
    if (st.stat) p.set("st", st.stat);
    if (st.my) p.set("my", st.my);
    if (st.q) p.set("q", st.q);
    if (st.since) p.set("d", st.since);
    if (st.sort !== "new") p.set("sort", st.sort);
    if (st.newOnly) p.set("new", "1");
    if (st.all) p.set("all", "1");
    var v = R.hashParams().get("v"); if (v) p.set("v", v);   // نافذة تفاصيل مفتوحة تبقى في الرابط
    R.setHash(p);
  }

  // ---------- البحث: كل كلمة يجب أن تظهر (رقم CVE، اسم منتج، كلمة من العنوان أو الملخص أو الوصف الأصلي)
  // [UX] Arabic and English names of the same thing count as one term («برامج الفدية» finds «ransomware» and the reverse)
  var SYN = [["برامج الفديه", "برمجيات الفديه", "فديه", "ransomware", "ransom"], ["تصيد", "phishing"], ["برمجيات خبيثه", "برمجيه خبيثه", "malware"],
    ["تسريب", "اختراق", "breach", "leak", "hacked"], ["ثغره", "ثغرات", "vulnerability", "vulnerabilities"], ["تحديث", "تحديثات", "update", "patch"],
    ["كروم", "chrome"], ["ويندوز", "windows"], ["مايكروسوفت", "microsoft"], ["ابل", "apple"], ["جوجل", "قوقل", "google"], ["اندرويد", "android"],
    ["لينكس", "linux"], ["سامسونج", "samsung"], ["ايفون", "iphone"], ["فورتينت", "fortinet", "fortigate"], ["سيسكو", "cisco"], ["اوراكل", "oracle"]];
  var SYN_RE = SYN.map(function (g) {
    var alt = g.map(function (w) { return w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); }).join("|");
    return new RegExp("(^|[^\\p{L}\\p{N}])(?:وال|بال|لل|ال|و|ب|ل)?(?:" + alt + ")", "u");
  });
  function hay(it) {
    if (it._hay == null || (det && !it._hayDet)) {
      var x = det && det[it.id];
      it._hay = R.norm([it.id, it.title, it.titleAr, it.summary, it.system, R.srcName(it.source), it.source, TYPES[it.type], x ? x.text : ""].join(" "));
      it._hayDet = !!det;
    }
    return it._hay;
  }
  // a term is a plain substring, or the index of a synonym group (matched at a word start)
  function terms() {
    var q = " " + R.norm(st.q).replace(/\s+/g, " ").trim() + " ", out = [];
    SYN.forEach(function (g, gi) {
      g.forEach(function (w) {
        if (w.indexOf(" ") < 0) return;
        var i = q.indexOf(" " + w + " "); if (i < 0) i = q.indexOf(" ال" + w + " ");
        if (i >= 0) { q = q.replace(new RegExp(" (?:ال)?" + w + " "), " "); out.push(gi); }
      });
    });
    q.split(" ").filter(Boolean).forEach(function (w) {
      var bare = w.replace(/^(?:وال|بال|ال)/, ""), gi = -1;
      SYN.forEach(function (g, k) { if (gi < 0 && (g.indexOf(w) >= 0 || g.indexOf(bare) >= 0)) gi = k; });
      out.push(gi >= 0 ? gi : w);
    });
    return out;
  }
  function hit(h, t) { return typeof t === "number" ? SYN_RE[t].test(h) : h.indexOf(t) !== -1; }

  // ---------- التصفية والترتيب
  function match(it, skip, tq) {
    if (skip !== "focus" && !st.all && !cveSearch() && !worth(it)) return false;
    if (skip !== "new" && st.newOnly && !isNew(it)) return false;
    if (skip !== "type" && !typeOk(it, st.type)) return false;
    if (skip !== "sev" && st.sev && sevOf(it) !== st.sev) return false;
    if (skip !== "risk" && st.risk && it.riskLevel !== st.risk) return false;
    if (skip !== "stat" && st.stat && (it.type !== "vul" || !pick(STATS, st.stat)[2](it))) return false;
    if (skip !== "my" && st.my && !pick(MINE, st.my)[2](it)) return false;
    if (skip !== "date" && st.since) {
      var hrs = RANGES.filter(function (r) { return r[0] === st.since; })[0][2];
      if (ageH(it) > hrs) return false;
    }
    if (st.q) {
      var h = hay(it), ts = tq || terms();
      for (var i = 0; i < ts.length; i++) if (!hit(h, ts[i])) return false;
    }
    return true;
  }
  function filtered(skip) { var tq = terms(); return all.filter(function (it) { return match(it, skip, tq); }); }
  function sorted(list) {
    return list.slice().sort(st.sort === "risk" ? function (a, b) { return R.riskRank(b) - R.riskRank(a) || rank(b) - rank(a) || b.t - a.t; }
      : st.sort === "imp" ? function (a, b) { return rank(b) - rank(a) || b.t - a.t; }
      : st.sort === "old" ? function (a, b) { return a.t - b.t; } : function (a, b) { return b.t - a.t; });
  }

  // ---------- بطاقة عنصر في الخلاصة: الأساسيات فقط، والتفاصيل في النافذة أو المصدر
  function sevPill(it) {
    var sv = sevOf(it), p = el("span", "pill", SEV[sv] + (it.score != null ? " " + Number(it.score).toFixed(1) : ""));
    p.style.setProperty("--c", "var(--s-" + sv + ")"); p.dataset.sev = sv; p.title = L("خطورة CVSS من NVD", "CVSS severity from NVD");
    return p;
  }
  // [2026-12-22] A card says what matters and nothing twice: headline (it names the product), two lines of summary, one line of facts.
  // Statuses appear only when they say something: "exploited" or "fix released", never "unknown". The details window has them all.
  function item(it) {
    var sv = sevOf(it), cv = R.splitCve(it), pp = parts(it), text = pp.body, vul = it.type === "vul";
    var art = el("article", "item" + (text ? "" : " compact") + (R.patched.has(it.id) ? " patched" : ""));
    art.id = "i-" + it.id; art.style.setProperty("--c", sv ? "var(--s-" + sv + ")" : it.type === "upd" ? (it.action ? "var(--s-critical)" : "var(--s-low)") : "var(--s-news)");
    var top = el("div", "item-top");
    top.appendChild(el("span", "tag", it.type === "upd" ? R.UTYPE[it.utype] : TYPES[it.type] || L("أخرى", "Other")));
    if (sv) top.appendChild(sevPill(it));
    if (vul && (it.expl === "confirmed" || it.expl === "poc")) top.appendChild(R.statusPill("expl", it, true));
    if (vul && (it.fix === "fixed" || it.fix === "workaround")) top.appendChild(R.statusPill("fix", it, true));
    if (vul && it.risk != null && (st.sort === "risk" || it.risk >= 70)) { var rb = R.riskBadge(it); if (st.sort !== "risk") rb.classList.add("opt"); top.appendChild(rb); }
    if (it.type === "upd" && it.action) top.appendChild(el("span", "pill kev", L("تحتاج تصرفاً", "Act now")));
    if (R.patched.has(it.id)) top.appendChild(el("span", "mine-tag", L("✓ حدّثتُ المنتج لدي", "✓ I updated it")));
    if (lastVisit && it.t > lastVisit) top.appendChild(el("span", "new", L("جديد", "New")));
    // under a day heading the hour is enough
    var byDay = st.sort === "new" || st.sort === "old";
    var tm = el("time", "time", (byDay ? "" : R.dayLabel(it.t) + R.comma) + R.timeF.format(it.t)); tm.dateTime = new Date(it.t).toISOString(); top.appendChild(tm);
    top.appendChild(R.saveBtn(it));
    art.appendChild(top);

    var url = R.safeUrl(it.link), title = pp.title, h = el("h3"); h.dir = R.dirOf(title);
    function details(label) {
      var a = el("a", null, label); a.href = "#v=" + encodeURIComponent(it.id);
      a.onclick = function (e) { e.preventDefault(); R.openDetail(it); }; return a;
    }
    // a vulnerability opens its details window; news and updates open their source
    if (vul) h.appendChild(details(title));
    else if (url) h.appendChild(R.link(el("a", null, title), url)); else h.textContent = title;
    art.appendChild(h);
    if (text) { var p = el("p", "sum", text); p.dir = R.dirOf(text); if (R.en) p.setAttribute("lang", "en"); art.appendChild(p); }

    var foot = el("div", "item-foot");
    if (cv.id) foot.appendChild(el("bdi", "cve", cv.id));
    if (it.type === "upd" && it.fixed) { var uf = el("span"); uf.appendChild(document.createTextNode(L("الإصدار: ", "Version: "))); var fv = el("bdi", null, it.fixed); fv.setAttribute("dir", "ltr"); uf.appendChild(fv); foot.appendChild(uf); }
    if (!vul) foot.appendChild(el("bdi", "src", R.srcName(it.source)));   // a vulnerability's source is its official record, linked below
    if (isNews(it) && !R.en && it.titleAr) { var o = el("span", "orig", it.title); o.setAttribute("dir", "ltr"); o.setAttribute("lang", "en"); o.title = it.title; foot.appendChild(o); }   // the source's own headline
    var acts = el("span", "item-links");
    if (vul) acts.appendChild(details(L("التفاصيل والحل", "Details and fix")));
    if (url) acts.appendChild(R.link(el("a", null, vul ? L("السجل الرسمي", "Official record") : it.type === "upd" ? L("نشرة الشركة", "Vendor bulletin") : L("المصدر", "Source")), url));
    if (it.linkBad && url) { var lb = el("span", "link-bad", L("الرابط الأصلي لا يعمل حالياً", "The original link is not working now")); lb.title = L("آخر فحص يومي للرابط أعاد «غير موجود» (404/410)", "The last daily link check got “not found” (404/410)"); acts.appendChild(lb); }
    foot.appendChild(acts);
    art.appendChild(foot);
    return art;
  }

  // ---------- الشريط الجانبي (كل عدّاد يحترم بقية الفلاتر، فالأرقام تتطابق مع ما ستراه)
  function chip(box, on, label, n, onclick) {
    var b = el("button", "filter"); b.type = "button"; b.setAttribute("aria-pressed", String(on));
    b.appendChild(el("span", null, label)); if (n != null) b.appendChild(el("span", "n", nf.format(n)));
    b.onclick = onclick; box.appendChild(b);
  }
  function renderSide() {
    // type counts for the floating sections menu (same filters as the list, except the type itself)
    var base = filtered("type"), cnt = { "": base.length };
    base.forEach(function (it) { cnt[it.type] = (cnt[it.type] || 0) + 1; });
    R.typeCounts = cnt; R.currentType = st.type;
    var kb = $("kinds"); kb.textContent = "";
    KINDS.forEach(function (k) {
      var n = base.filter(function (it) { return typeOk(it, k[0]); }).length;
      var on = st.type === k[0] || (k[0] === "news" && !!st.type && st.type !== "vul" && st.type !== "upd");
      var b = el("button", "kind"); b.type = "button"; b.setAttribute("aria-pressed", String(on));
      b.appendChild(el("span", null, k[1])); b.appendChild(el("span", "n", nf.format(n)));
      b.onclick = function () { st.type = k[0]; if (k[0] !== "vul") { st.sev = ""; st.risk = ""; st.stat = ""; } update(); };
      kb.appendChild(b);
    });

    var db = $("dates"); db.textContent = "";
    var dbase = filtered("date");
    RANGES.forEach(function (r) {
      var n = r[2] ? dbase.filter(function (it) { return ageH(it) <= r[2]; }).length : dbase.length;
      chip(db, st.since === r[0], r[1], n, function () { st.since = r[0]; update(); });
    });

    var vul = filtered("sev").filter(function (it) { return it.type === "vul"; }), sc = {};
    vul.forEach(function (it) { var s = sevOf(it); sc[s] = (sc[s] || 0) + 1; });
    // الشريط للعرض فقط، والأزرار هي صفوف المفتاح (أهداف لمس أكبر من شريط ارتفاعه 12px)
    var bar = $("sevbar"), lg = $("sevlegend"); bar.textContent = ""; lg.textContent = "";
    bar.classList.toggle("picking", !!st.sev);
    SEV_ORDER.forEach(function (s) {
      if (!sc[s] && st.sev !== s) return;
      var seg = el("span", st.sev === s ? "on" : null); seg.style.setProperty("--c", "var(--s-" + s + ")"); seg.style.flex = String(sc[s] || 0); bar.appendChild(seg);
      var li = el("li"), b = el("button", "sev-btn"); b.type = "button"; b.style.setProperty("--c", "var(--s-" + s + ")");
      b.setAttribute("aria-pressed", String(st.sev === s));
      b.appendChild(el("span", null, SEV[s])); b.appendChild(el("span", "n", nf.format(sc[s] || 0)));
      b.onclick = function () { st.sev = st.sev === s ? "" : s; if (st.sev) st.type = "vul"; update(); };
      li.appendChild(b); lg.appendChild(li);
    });
    $("sev-box").hidden = !vul.length && !st.sev;
    // [UX] vulnerability status (exploitation / fix): each count respects the other filters
    var sb = $("stats"); sb.textContent = "";
    var sv = filtered("stat").filter(function (it) { return it.type === "vul"; });
    STATS.forEach(function (s) {
      var n = sv.filter(s[2]).length;
      if (!n && st.stat !== s[0]) return;
      chip(sb, st.stat === s[0], s[1], n, function () { st.stat = st.stat === s[0] ? "" : s[0]; if (st.stat) st.type = "vul"; update(); });
    });
    $("stat-box").hidden = !sv.length && !st.stat;
    // [UX] personal lists, shown only once something is saved or marked
    var mb = $("mine"); mb.textContent = "";
    var mv = filtered("my"), anyMine = false;
    MINE.forEach(function (m) {
      var n = mv.filter(m[2]).length;
      if (!n && st.my !== m[0]) return;
      anyMine = true;
      chip(mb, st.my === m[0], m[1], n, function () { st.my = st.my === m[0] ? "" : m[0]; update(); });
    });
    $("my-box").hidden = !anyMine;
    if (st.my === "recent") {
      var cr = el("button", "clear", L("مسح سجل المشاهدة", "Clear viewing history")); cr.type = "button";
      cr.onclick = function () { R.recent.clear(); st.my = ""; update(); }; mb.appendChild(cr);
    }
    // [CTI] risk-level filter: each count respects the other filters
    var rb = $("risks"); rb.textContent = "";
    var rv = filtered("risk").filter(function (it) { return it.type === "vul"; }), rc = {};
    rv.forEach(function (it) { rc[it.riskLevel] = (rc[it.riskLevel] || 0) + 1; });
    R.RISK_ORDER.forEach(function (k) {
      if (!rc[k] && st.risk !== k) return;
      chip(rb, st.risk === k, R.RISK[k], rc[k] || 0, function () { st.risk = st.risk === k ? "" : k; if (st.risk) st.type = "vul"; update(); });
    });
    $("risk-box").hidden = !rv.length && !st.risk;
    $("clear-wrap").hidden = !filtering();
    var n = (st.sev ? 1 : 0) + (st.risk ? 1 : 0) + (st.stat ? 1 : 0) + (st.my ? 1 : 0) + (st.since ? 1 : 0) + (st.newOnly ? 1 : 0);
    $("filters-on").textContent = n ? (R.en ? n + " active" : n === 1 ? "تصفية واحدة فعّالة" : n === 2 ? "تصفيتان فعّالتان" : nf.format(n) + " تصفيات فعّالة") : "";
  }

  // ---------- الخلاصة
  // One product often gets many records on the same day (a browser release, one researcher's report). Newest-first, they share one
  // card: the most severe record, then a button that lists the others. Nothing is removed, and a search or another order lists every record.
  var openGroups = {}, FOLD = 3;
  function rowsOf(list) {
    if (st.sort !== "new" || st.q) return list.map(function (it) { return { it: it, rest: [] }; });
    var g = {}, out = [];
    list.forEach(function (it) {
      var k = it.type === "vul" && !it.kev && it.system && it.system !== R.UNSPEC ? R.dayLabel(it.t) + "|" + it.system : null;
      if (k && g[k]) { g[k].rest.push(it); return; }
      var r = { it: it, rest: [], key: k }; if (k) g[k] = r; out.push(r);
    });
    var flat = [];
    out.forEach(function (r) {
      if (r.rest.length + 1 < FOLD) { flat.push({ it: r.it, rest: [] }); r.rest.forEach(function (x) { flat.push({ it: x, rest: [] }); }); return; }
      var all_ = [r.it].concat(r.rest).sort(function (a, b) { return rank(b) - rank(a) || b.t - a.t; });
      flat.push({ it: all_[0], rest: all_.slice(1), key: r.key });
    });
    return flat;
  }
  function moreOf(r) {
    var box = el("div", "fold"), b = el("button", "fold-btn"), n = r.rest.length; b.type = "button";
    var name = el("bdi", null, R.sysName(r.it.system)), lab = el("span");
    var inner = el("div", "fold-rest"); inner.hidden = true;
    function paint(on) {
      b.setAttribute("aria-expanded", String(on)); lab.textContent = "";
      lab.appendChild(document.createTextNode(on ? L("إخفاء بقية ثغرات ", "Hide the other vulnerabilities in ")
        : R.en ? "Show " + n + " more in " : "عرض " + R.count(n, "ثغرة أخرى", "ثغرتين أخريين", "ثغرات أخرى", "ثغرة أخرى") + " في "));
      lab.appendChild(name);
      if (on && !inner.firstChild) r.rest.forEach(function (it) { inner.appendChild(item(it)); });
      inner.hidden = !on;
    }
    b.appendChild(lab); b.onclick = function () { openGroups[r.key] = !openGroups[r.key]; paint(openGroups[r.key]); };
    box.appendChild(b); box.appendChild(inner); paint(!!openGroups[r.key]);
    return box;
  }
  function renderFeed() {
    var list = sorted(filtered()), rows = rowsOf(list);
    var feed = $("feed"); feed.textContent = ""; feed.setAttribute("aria-busy", "false");
    $("result").textContent = filtering() ? (L("النتائج: ", "Results: ") + nf.format(list.length) + L(" من ", " of ") + nf.format(all.length)) : "";
    if (!list.length) {
      var e = el("div", "empty");
      if (!all.length) {
        e.appendChild(el("b", null, L("لا توجد عناصر في ملف البيانات بعد. ", "No items in the data file yet. ")));
        e.appendChild(document.createTextNode(L("ستظهر هنا بعد أول دورة تحديث ناجحة للرادار.", "They will appear after the radar's first successful update.")));
      } else if (st.my && !(st.type || st.sev || st.stat || st.q || st.since || st.newOnly)) {
        e.appendChild(el("b", null, st.my === "saved" ? L("لا عناصر محفوظة هنا. ", "Nothing saved here. ") : L("لم تعلّم أي ثغرة بعد. ", "You have not marked any vulnerability yet. ")));
        e.appendChild(document.createTextNode(L("قد يكون العنصر خرج من بيانات الموقع الحالية.", "The item may have left the site's current data.")));
      } else if (st.newOnly && !(st.type || st.sev || st.q || st.since)) {
        e.appendChild(el("b", null, lastVisit ? L("لا جديد منذ زيارتك الأخيرة. ", "Nothing new since your last visit. ")
          : L("لم يصل شيء في آخر ", "Nothing arrived in the last ") + R.countL(FIRST_VISIT_H, ["ساعة", "ساعتين", "ساعات", "ساعة"], ["hour", "hours"]) + ". "));
        e.appendChild(document.createTextNode(L("الرادار يتحدث كل ساعة، أو أطفئ «الجديد فقط» لترى كل ما رصدناه.", "The radar updates hourly. Turn off “New only” to see everything.")));
      } else {
        e.appendChild(el("b", null, st.q ? L("لا نتائج لـ «", "No results for “") + st.q + L("». ", "”. ") : L("لا توجد نتائج مطابقة. ", "No matching results. ")));
        e.appendChild(document.createTextNode(st.q
          ? L("جرّب كلمة أقل أو اسم المنتج بالإنجليزية (مثل Chrome)، أو رقم CVE كاملاً.", "Try fewer words, the product's name, or a full CVE number.")
          : L("وسّع نطاق التاريخ أو ألغِ بعض التصفيات.", "Widen the date range or clear some filters.")));
        var cb = el("button", "btn", L("إلغاء البحث والتصفية", "Clear search and filters")); cb.type = "button"; cb.onclick = clearAll; e.appendChild(cb);
      }
      feed.appendChild(e);
    }
    renderNewSwitch();
    var fl = $("focus-line"), hid = all.filter(function (it) { return !worth(it) && match(it, "focus"); }).length;
    fl.textContent = "";
    if (cveSearch()) fl.hidden = true;
    else if (!st.all && hid) {
      fl.hidden = false;
      fl.appendChild(document.createTextNode(R.en ? hid + " low-value vulnerabilities are hidden (not scored yet, or medium / low with no known fix). "
        : "أخفينا " + R.count(hid, "ثغرة واحدة", "ثغرتين", "ثغرات", "ثغرة") + " قليلة الفائدة الآن (غير مقيّمة، أو متوسطة ومنخفضة بلا إصلاح معروف). "));
      var sb = el("button", "link-btn", L("اعرضها", "Show them")); sb.type = "button"; sb.onclick = function () { st.all = true; update(); }; fl.appendChild(sb);
    } else if (st.all) {
      fl.hidden = false;
      fl.appendChild(document.createTextNode(L("تعرض كل الثغرات، ومنها غير المقيّمة. ", "Showing every vulnerability, unscored ones included. ")));
      var hb = el("button", "link-btn", L("ارجع للعرض المركّز", "Back to the focused view")); hb.type = "button"; hb.onclick = function () { st.all = false; update(); }; fl.appendChild(hb);
    } else fl.hidden = true;
    var lastDay = null, frag = document.createDocumentFragment();
    rows.slice(0, st.shown).forEach(function (r) {
      if (st.sort !== "imp" && st.sort !== "risk") { var d = R.dayLabel(r.it.t); if (d !== lastDay) { frag.appendChild(el("h3", "day", d)); lastDay = d; } }
      frag.appendChild(item(r.it));
      if (r.rest.length) frag.appendChild(moreOf(r));
    });
    feed.appendChild(frag);
    var more = $("more"), rest = rows.length - st.shown;
    more.hidden = rest <= 0; more.textContent = L("عرض المزيد (", "Show more (") + nf.format(rest) + L(" متبقية)", " left)");
    $("sort").value = st.sort;
  }

  // ---------- مفتاح «الجديد فقط»
  function renderNewSwitch() {
    var tq = terms(), n = all.filter(function (it) { return isNew(it) && match(it, "new", tq); }).length;
    var b = $("newonly");
    b.setAttribute("aria-checked", String(st.newOnly));
    $("newonly-count").textContent = "(" + nf.format(n) + ")";
    b.title = lastVisit
      ? L("ما وصل منذ زيارتك السابقة: ", "What arrived since your previous visit: ") + R.at(lastVisit)
      : L("أول زيارة لك: نعرض ما وصل في آخر ", "First visit: showing what arrived in the last ") + R.countL(FIRST_VISIT_H, ["ساعة", "ساعتين", "ساعات", "ساعة"], ["hour", "hours"]);
    b.disabled = !st.newOnly && n === 0;
  }

  function update(keepShown) {
    if (!keepShown) st.shown = PAGE;
    document.body.classList.toggle("searching", !!st.q);   // while searching, the results come straight under the search box
    $("q-clear").hidden = !$("q").value; $("q-kbd").hidden = !!$("q").value;
    renderSide(); renderFeed(); writeHash(); renderLearnHits();
  }
  // ---------- [Learn] matching dictionary terms and lessons above the results while searching
  function renderLearnHits() {
    var box = $("learn-hits"), q = R.norm(st.q || "");
    if (q.length < 2 || cveSearch()) { box.hidden = true; box.textContent = ""; return; }
    R.glossary().then(function (gl) {
      if (R.norm(st.q || "") !== q) return;   // a newer search already ran
      var idx = R.learnIndex || {}, has = function (s) { return R.norm(String(s || "")).indexOf(q) >= 0; };
      var ts = Object.keys(gl).map(function (k) { return gl[k]; }).filter(function (t) { return has(t.name) || has(t.key) || (q.length > 3 && has(t.simple)); }).slice(0, 4);
      var ls = (idx.lessons || []).filter(function (l) { return has(l.title) || has(l.title_en) || (q.length > 3 && has(l.goal)); }).slice(0, 2);
      box.textContent = "";
      if (!ts.length && !ls.length) { box.hidden = true; return; }
      box.appendChild(el("b", null, L("من «تعلّم مع رادار»:", "From Learn with Radar:")));
      ts.forEach(function (t) { var a = el("a", "lh-term", t.name); a.href = "learn.html#t-" + t.key; a.title = t.simple; box.appendChild(a); });
      ls.forEach(function (l) { var a = el("a", "lh-lesson", L("درس: ", "Lesson: ") + l.title); a.href = "learn/" + l.slug + ".html"; box.appendChild(a); });
      box.hidden = false;
    }, function () { box.hidden = true; });
  }
  function clearAll() { st.type = ""; st.sev = ""; st.risk = ""; st.stat = ""; st.my = ""; st.q = ""; st.since = ""; st.newOnly = false; $("q").value = ""; update(); }
  // [UX] the floating sections button calls this on the home page (elsewhere it links to index.html#type=...)
  R.onPickType = function (t) {
    st.type = TYPES[t] || t === "news" ? t : ""; if (st.type !== "vul") { st.sev = ""; st.risk = ""; st.stat = ""; }
    st.q = ""; $("q").value = ""; update(); scrollTo($("main"));
  };

  // ---------- الانتقال إلى عنصر (من الرادار)
  function focusItem(id) {
    var it = byId[id]; if (!it) return;
    if (!match(it)) { st.all = true; st.type = ""; st.sev = ""; st.risk = ""; st.stat = ""; st.my = ""; st.q = ""; st.since = ""; st.newOnly = false; $("q").value = ""; }
    var idx = 0;
    rowsOf(sorted(filtered())).forEach(function (r, k) { if (r.it === it) idx = k; else if (r.rest.indexOf(it) >= 0) { idx = k; openGroups[r.key] = true; } });
    if (idx >= st.shown) st.shown = Math.ceil((idx + 1) / PAGE) * PAGE;
    update(true);
    var node = $("i-" + id); if (!node) return;
    scrollTo(node, "center");
    node.classList.remove("flash"); void node.offsetWidth; node.classList.add("flash");
    var a = node.querySelector("h3 a"); if (a) a.focus({ preventScroll: true });
  }

  // ---------- [UX] «ما يحتاج انتباهك الآن»: 3-4 cards, exploited first, then risk; one card per CVE
  function attention() {
    // scored ones only (a CVSS score from NVD), most urgent first; unscored ones stay in the list below
    var seen = {}, c = all.filter(function (it) { return R.isCrit(it) && it.score != null; }).sort(function (a, b) {
      return (b.kev - a.kev) || R.riskRank(b) - R.riskRank(a) || (b.score || 0) - (a.score || 0) || b.t - a.t;
    });
    return c.filter(function (it) { var k = R.splitCve(it).id || it.id; if (seen[k]) return false; seen[k] = 1; return true; });
  }
  function renderNow() {
    var c = attention();
    var crit = c.filter(function (it) { return it.severity === "critical"; }).length;
    var kev = c.filter(function (it) { return it.kev; }).length;
    var lede = $("lede"); lede.textContent = "";
    if (c.length) {
      lede.appendChild(document.createTextNode(L("مرتبة: ", "Ordered: ")));
      lede.appendChild(el("strong", null, kev ? L("ما ثبت استغلاله أولاً", "known exploited first") : L("الأعلى خطراً أولاً", "highest risk first")));
      lede.appendChild(document.createTextNode(L("، ثم درجة الخطر. اضغط أي بطاقة للتفاصيل والحل.", ", then risk score. Open any card for details and the fix.")));
    } else lede.textContent = L("لا شيء عاجل الآن: لا ثغرات حرجة ولا مستغلة في بيانات الرادار. آخر الأخبار في الأسفل.", "Nothing urgent right now: no critical or exploited vulnerabilities in the radar's data. The latest news is below.");
    var ol = $("now"); ol.textContent = ""; topIds = {};
    if (!c.length) { var q = el("li", "now-empty"); q.appendChild(el("b", null, L("الوضع هادئ", "All quiet"))); q.appendChild(el("span", null, L("سنعرض هنا أي ثغرة حرجة أو مستغلة فور رصدها.", "Any critical or exploited vulnerability will show here as soon as it is detected."))); ol.appendChild(q); }
    c.slice(0, NOW_N).forEach(function (it) {
      topIds[it.id] = true;
      var sv = sevOf(it), cv = R.splitCve(it);
      var li = el("li"), card = el("article", "ncard" + (it.kev ? " is-kev" : "")); card.style.setProperty("--c", "var(--s-" + sv + ")");
      var sc = el("div", "ncard-score");
      // no CVSS yet: an exploited one says so instead of a bare question mark
      sc.appendChild(el("b", "num", it.score != null ? Number(it.score).toFixed(1) : it.kev ? "!" : "—"));
      sc.appendChild(el("span", null, it.score != null ? "CVSS" : it.kev ? L("مستغلة", "Exploited") : L("غير مقيّمة", "Not scored")));
      card.appendChild(sc);
      var body = el("div", "ncard-body");
      var h = el("h3"), ti = R.titleOf(it), a = el("a", null, ti); a.href = "#v=" + encodeURIComponent(it.id); h.dir = R.dirOf(ti);
      a.onclick = function (e) { e.preventDefault(); R.openDetail(it); };
      h.appendChild(a); body.appendChild(h);
      if (R.en) { var pr = el("p", "ncard-prod"); pr.appendChild(el("bdi", null, R.sysName(it.system))); body.appendChild(pr); }   // the Arabic headline already names the product
      var hd = el("div", "ncard-top");
      if (it.expl === "confirmed" || it.expl === "poc") hd.appendChild(R.statusPill("expl", it, true));
      if (it.fix === "fixed" || it.fix === "workaround") hd.appendChild(R.statusPill("fix", it, true));
      hd.appendChild(el("bdi", "cve", cv.id || it.id));
      var tm = el("time", null, R.fmtDate(it.date) || R.ago(it.t)); tm.dateTime = new Date(it.t).toISOString(); tm.title = R.dateLabel(it); hd.appendChild(tm);
      body.appendChild(hd);
      // what an attacker can do, then the fix when a specific one is known
      if (R.sumOf(it)) { var ps = el("p", "ncard-sum", R.sumOf(it)); ps.dir = "rtl"; body.appendChild(ps); }
      if (it.fix === "fixed" || it.fix === "workaround") {
        var fx = el("p", "ncard-fix"); fx.appendChild(el("b", null, L("الحل: ", "Fix: ")));
        fx.appendChild(document.createTextNode(it.fix === "fixed" ? L("صدر إصلاح رسمي، فحدّث المنتج من رابط الشركة.", "An official fix is out: update from the vendor's link.")
          : L("طبّق الحل المؤقت إلى أن يصدر الإصلاح.", "Apply the workaround until a fix ships."))); body.appendChild(fx);
      }
      card.appendChild(body);
      li.appendChild(card); ol.appendChild(li);
    });
    var more = $("now-more");
    more.textContent = c.length > NOW_N ? L("عرض جميع التنبيهات (", "View all alerts (") + nf.format(c.length) + L(")", ")") : L("عرض جميع التنبيهات", "View all alerts");
  }

  // ---------- [UX] Today on the radar: one vulnerability, one security update, one news item, each with why it matters.
  // "Why it matters" is written from the item's own facts with fixed rules; news shows its source's summary instead.
  function renderToday() {
    var box = $("today"); box.textContent = "";
    // not one of the cards already in the panel below; the newest of the rest
    var vul = attention().filter(function (it) { return !topIds[it.id]; }).sort(function (a, b) { return b.t - a.t; })[0] || attention()[0];
    var upds = all.filter(function (it) { return it.type === "upd" && it.utype !== "release" && ageH(it) <= 72; })
      .sort(function (a, b) { return (b.action - a.action) || ((b.cveN || 0) - (a.cveN || 0)) || b.t - a.t; });
    // shopping and deals stories are not "important news"; security first, then AI and platforms, then the rest
    var DEALS = /(deals?|sale|discount|% off|black friday|cyber monday|prime day|coupon|gift guide|best .{0,30} to buy)/i;
    var PRI = { sec: 3, ai: 2, os: 2, dev: 1, fix: 1, gen: 1 };
    var news = all.filter(function (it) { return it.type !== "vul" && it.type !== "upd" && (it.sumSrc === "llm" || it.sumSrc === "edited") && it.summary && ageH(it) <= 36 && !DEALS.test(it.title); })
      .sort(function (a, b) { return (PRI[b.type] || 0) - (PRI[a.type] || 0) || b.t - a.t; });
    function tcard(kind, label, color, it, title, why, href, onClick) {
      var c = el("article", "t-card"); c.style.setProperty("--c", color);
      var top = el("div", "t-top"); top.appendChild(el("span", "t-kind", label));
      if (it) { var tm = el("time", null, R.ago(it.t)); tm.dateTime = new Date(it.t).toISOString(); top.appendChild(tm); }
      c.appendChild(top);
      if (!it) { c.appendChild(el("p", "t-why", L("لا جديد في هذا القسم خلال آخر يومين.", "Nothing new here in the last two days."))); box.appendChild(c); return; }
      var h = el("h3"), a = el("a", null, title); h.dir = R.dirOf(title);
      if (onClick) { a.href = href; a.onclick = onClick; } else if (R.safeUrl(href)) R.link(a, R.safeUrl(href));
      h.appendChild(a); c.appendChild(h);
      if (why[1]) { var w = el("p", "t-why"); w.appendChild(el("b", null, why[0])); w.appendChild(document.createTextNode(why[1])); c.appendChild(w); }
      c.appendChild(el("p", "t-src", L("المصدر: ", "Source: ") + R.srcName(it.source)));
      box.appendChild(c);
    }
    if (vul) {
      var cv = R.splitCve(vul);
      var why = (vul.kev ? L("ثبت أن المهاجمين يستغلونها", "Attackers are known to exploit it") : vul.pubExploit ? L("تفاصيل استغلالها منشورة", "Exploit details are public") : L("خطورتها عالية", "It is highly severe"))
        + L("، ودرجتها ", ", CVSS ") + Number(vul.score).toFixed(1) + L(" من 10. ", " of 10. ")
        + (vul.fix === "fixed" ? L("وصدر لها إصلاح رسمي.", "An official fix is out.") : vul.fix === "workaround" ? L("ويتوفر لها حل مؤقت.", "A workaround is available.") : L("ولم نجد إصلاحاً موثّقاً بعد، فراجع نشرة الشركة.", "No documented fix found yet; check the vendor."));
      tcard("vul", L("ثغرة اليوم", "Vulnerability"), "var(--s-" + sevOf(vul) + ")", vul, !R.en ? R.titleOf(vul) : (cv.id ? cv.id + " in " : "") + R.sysName(vul.system),
        [L("لماذا تهمك: ", "Why it matters: "), why], "#v=" + encodeURIComponent(vul.id), function (e) { e.preventDefault(); R.openDetail(vul); });
    } else tcard("vul", L("ثغرة اليوم", "Vulnerability"), "var(--s-unknown)", null);
    var u = upds[0];
    if (u) {
      var uw = (u.cveN ? (R.en ? "Fixes " + u.cveN + " vulnerabilities" : "يصلح " + R.count(u.cveN, "ثغرة واحدة", "ثغرتين", "ثغرات", "ثغرة")) : L("نشرة أمنية من الشركة", "A security bulletin from the vendor"))
        + L(" في ", " in ") + (u.product || u.system) + (u.action ? L("، منها ثغرة ثبت استغلالها", ", one of them known exploited") : "")
        + (u.fixed ? L("، والإصدار المصحح ", "; fixed in ") + u.fixed : "") + ".";
      tcard("upd", L("تحديث أمني", "Security update"), u.action ? "var(--s-critical)" : "var(--s-low)", u, R.titleOf(u), [L("لماذا يهمك: ", "Why it matters: "), uw], u.link);
    } else tcard("upd", L("تحديث أمني", "Security update"), "var(--s-low)", null);
    var n = news[0];
    if (n) tcard("news", n.type === "sec" ? L("خبر أمني", "Security news") : L("خبر تقني", "Tech news"), "var(--s-news)", n, R.titleOf(n),
      [L("الخلاصة: ", "In short: "), R.en ? "" : n.summary], n.link);
    else tcard("news", L("خبر اليوم", "News"), "var(--s-news)", null);
  }
  function renderExplore() {
    var box = $("explore"); box.textContent = "";
    var cnt = function (f) { return all.filter(f).length; };
    [["alerts.html", L("الثغرات", "Vulnerabilities"), L("المستغلة والحرجة، وحالة إصلاح كل ثغرة", "Exploited and critical, with each fix status"), cnt(function (it) { return it.type === "vul"; }), "var(--s-critical)"],
     ["news.html", L("الأخبار", "News"), L("أخبار التقنية والأمن بالعربي من مصادرها", "Tech and security news in Arabic, from the source"), cnt(function (it) { return it.type !== "vul" && it.type !== "upd"; }), "var(--s-news)"],
     ["updates.html", L("التحديثات الأمنية", "Security updates"), L("نشرات الشركات الرسمية والإصدارات المصححة", "Vendor bulletins and fixed versions"), cnt(function (it) { return it.type === "upd"; }), "var(--s-low)"],
     ["report.html#week=latest", L("التقرير الأسبوعي", "Weekly report"), L("أهم ما حدث في الأسبوع في صفحة واحدة", "The week's essentials on one page"), null, "var(--accent)"],
     ["trends.html", L("الاتجاهات والخريطة", "Trends and map"), L("كيف تتغير الأرقام، وأين تقع الهجمات", "How the numbers move, and where attacks land"), null, "var(--s-medium)"]
    ].forEach(function (x) {
      var a = el("a", "ex-tile"); a.href = x[0]; a.style.setProperty("--c", x[4]);
      var t = el("b", null, x[1]); if (x[3] != null) t.appendChild(el("small", "num", nf.format(x[3]))); a.appendChild(t);
      a.appendChild(el("span", null, x[2]));
      box.appendChild(a);
    });
  }

  // ---------- [UX] key figures from the real data, last data update, search suggestions
  function renderKpis() {
    var vul = all.filter(function (it) { return it.type === "vul"; });
    var rows = [
      ["crit", vul.filter(function (it) { return it.severity === "critical"; }).length, L("ثغرة حرجة", "critical vulnerabilities"), "critical", function () { st.type = "vul"; st.sev = "critical"; st.stat = ""; }],
      ["expl", vul.filter(function (it) { return it.expl === "confirmed"; }).length, L("ثبت استغلالها", "known exploited"), "critical", function () { st.type = "vul"; st.stat = "expl"; st.sev = ""; }],
      ["fixed", vul.filter(function (it) { return it.fix === "fixed"; }).length, L("صدر لها إصلاح موثّق", "with a documented fix"), "low", function () { st.type = "vul"; st.stat = "fixed"; st.sev = ""; }],
      ["news", all.filter(function (it) { return it.type !== "vul" && ageH(it) <= 24; }).length, L("خبر وتحديث في آخر 24 ساعة", "news items and updates in 24 hours"), "news", function () { st.type = ""; st.sev = ""; st.stat = ""; st.since = "24h"; }]
    ];
    var ul = $("kpis"); ul.textContent = "";
    rows.forEach(function (r) {
      var li = el("li"), b = el("button", "kpi"); b.type = "button"; b.style.setProperty("--c", "var(--s-" + r[3] + ")");
      b.appendChild(el("b", "num", nf.format(r[1]))); b.appendChild(el("span", null, r[2]));
      b.title = L("اعرضها في القائمة", "Show them in the list");
      b.onclick = function () { st.q = ""; $("q").value = ""; st.risk = ""; st.my = ""; st.newOnly = false; r[4](); update(); scrollTo($("main")); };
      li.appendChild(b); ul.appendChild(li);
    });
    var up = $("updated"); up.textContent = "";
    up.appendChild(document.createTextNode(L("آخر تحديث للبيانات: ", "Data last updated: ")));
    var t = el("time", null, R.dateF.format(genAt) + L("، الساعة ", ", ") + R.timeF.format(genAt)); t.dateTime = new Date(genAt).toISOString(); up.appendChild(t);
    up.appendChild(document.createTextNode(L(". يتحدث تلقائياً كل ساعة تقريباً، وليس لحظياً.", ". Updates automatically about once an hour, not in real time.")));
  }
  // suggestions that would find nothing in today's data are skipped, so a suggestion never leads to an empty list
  function renderSugg() {
    var box = $("q-sugg"); box.textContent = "";
    var cand = ["CVE", "Chrome", "Windows", L("برامج الفدية", "Ransomware"), "Microsoft", L("تسريب", "Breach"), "Linux", "Apple"], keep = st.q, out = [];
    cand.forEach(function (s) {
      if (out.length >= 4) return; st.q = s; var tq = terms();
      if (!all.length || all.some(function (it) { var h = hay(it); return tq.every(function (t) { return hit(h, t); }); })) out.push(s);
    });
    st.q = keep;
    out.forEach(function (s) {
      var b = el("button", "sugg", s); b.type = "button"; if (/^[A-Za-z]/.test(s)) b.setAttribute("dir", "ltr");
      b.onclick = function () { $("q").value = s; st.q = s; loadDet(); update(); $("q").focus(); };
      box.appendChild(b);
    });
  }

  // ---------- شاشة الرادار
  function radarGrid() {
    var g = $("grid"); g.textContent = "";
    g.appendChild(svg("circle", { r: 108, "class": "bezel" }));
    // علامات الإطار كل 10 درجات، وأطول كل 30
    for (var d = 0; d < 360; d += 10) {
      var a = d * Math.PI / 180, r1 = d % 30 ? 104 : 101;
      g.appendChild(svg("line", { x1: (r1 * Math.sin(a)).toFixed(2), y1: (-r1 * Math.cos(a)).toFixed(2), x2: (107 * Math.sin(a)).toFixed(2), y2: (-107 * Math.cos(a)).toFixed(2), "class": "tick" }));
    }
    [3, 6, 12, 24].forEach(function (hh) {
      var rr = 100 * Math.sqrt(hh / WINDOW_H);
      g.appendChild(svg("circle", { r: rr, "class": "ring" + (hh === 24 ? " outer" : "") }));
      var t = svg("text", { x: 2, y: (-rr - 1.5).toFixed(1), "class": "ring-label" }); t.textContent = hh + L(" س", "h"); g.appendChild(t);
    });
    g.appendChild(svg("line", { x1: -100, y1: 0, x2: 100, y2: 0, "class": "axis" }));
    g.appendChild(svg("line", { x1: 0, y1: -100, x2: 0, y2: 100, "class": "axis" }));
  }
  // [UX] What the radar shows (visual only: the counts always describe the real data).
  //   key = critical/high vulnerabilities and anything known exploited (default, calm); vul = every vulnerability; all = everything.
  var RMODES = { key: function (it) { return it.type === "vul" && (it.kev || it.severity === "critical" || it.severity === "high"); },
    vul: function (it) { return it.type === "vul"; }, all: function () { return true; } };
  var rmode = "key";
  try { var sm = sessionStorage.getItem("radar-mode"); if (RMODES[sm]) rmode = sm; } catch (e) {}
  var GROUP_R = 7.5;   // points closer than this (in radar units, the screen is 200 across) are drawn as one group
  function radarMode(m) {
    rmode = m; try { sessionStorage.setItem("radar-mode", m); } catch (e) {}
    document.querySelectorAll("#radar-mode button").forEach(function (b) { b.setAttribute("aria-pressed", String(b.dataset.m === m)); });
    closePop(); renderRadar();
  }
  function closePop() { var p = $("radar-pop"); if (!p.hidden) { p.hidden = true; p.textContent = ""; } }
  function openPop(members, x, y) {
    var pop = $("radar-pop"), box = $("radar"); pop.textContent = "";
    var hd = el("div", "rp-head");
    var h = el("b", null, R.en ? members.length + " items close together" : R.count(members.length, "عنصر واحد", "عنصران", "عناصر", "عنصراً") + " متقاربة");
    h.id = "radar-pop-h"; hd.appendChild(h);
    var x0 = el("button", "rp-close"); x0.type = "button"; x0.setAttribute("aria-label", L("إغلاق", "Close")); x0.textContent = "×"; x0.onclick = closePop; hd.appendChild(x0);
    pop.appendChild(hd);
    var ul = el("ul");
    members.slice().sort(function (a, b) { return rank(b) - rank(a) || b.t - a.t; }).forEach(function (it) {
      var sv = sevOf(it), li = el("li"), b = el("button", "rp-item"); b.type = "button";
      b.style.setProperty("--c", sv ? "var(--s-" + sv + ")" : "var(--s-news)");
      var t = el("span", "rp-t", R.titleOf(it)); t.dir = R.dirOf(t.textContent); b.appendChild(t);
      b.appendChild(el("span", "rp-m", (sv ? SEV[sv] + (it.score != null ? " " + Number(it.score).toFixed(1) : "") : TYPES[it.type])
        + (it.kev ? R.comma + L("ثبت استغلالها", "known exploited") : "") + R.comma + R.timeF.format(it.t) + " (" + R.ago(it.t) + ")"));
      b.onclick = function () { closePop(); if (it.type === "vul") R.openDetail(it); else focusItem(it.id); };
      li.appendChild(b); ul.appendChild(li);
    });
    pop.appendChild(ul);
    pop.hidden = false;
    var bb = box.getBoundingClientRect();
    pop.style.left = Math.min(Math.max(x - 150, 0), Math.max(bb.width - 300, 0)) + "px";
    pop.style.top = Math.min(Math.max(y + 12, 0), Math.max(bb.width - 60, 0)) + "px";
    x0.focus({ preventScroll: true });
  }
  document.addEventListener("keydown", function (e) { if (e.key === "Escape") closePop(); });
  document.addEventListener("click", function (e) { var p = $("radar-pop"); if (!p.hidden && !p.contains(e.target) && !e.target.closest(".blip")) closePop(); });
  document.querySelectorAll("#radar-mode button").forEach(function (b) { b.setAttribute("aria-pressed", String(b.dataset.m === rmode)); b.onclick = function () { radarMode(b.dataset.m); }; });
  // [a11y] the sweep turns for as long as the page is open, so it gets a pause button (WCAG 2.2.2); the choice is remembered
  (function () {
    var bt = $("radar-still"), fig = $("radar"); if (!bt || !fig) return;
    function still(on, keep) { fig.classList.toggle("still", on); bt.setAttribute("aria-pressed", String(on)); if (keep) R.store("radar-still", on ? "1" : "0"); }
    still(R.store("radar-still") === "1", false);
    bt.onclick = function () { still(bt.getAttribute("aria-pressed") !== "true", true); };
  })();

  function renderRadar() {
    var bl = $("blips"); bl.textContent = "";
    var ld = $("radar-load"); if (ld) ld.remove();
    var inWin = all.filter(function (it) { var a = ageH(it); return a >= -0.5 && a <= WINDOW_H; });
    var pts = inWin.filter(RMODES[rmode]);
    var tip = $("tip"), box = $("radar");
    // position of every item: angle from its id (stable), distance from its age (newest at the centre)
    var placed = pts.map(function (it) {
      var ang = hash(it.id) * Math.PI * 2;
      var r = 100 * Math.sqrt(Math.min(Math.max(ageH(it), 0.05), WINDOW_H) / WINDOW_H) + (hash(it.id + "#r") - 0.5) * 9;
      r = Math.min(Math.max(r, 7), 100);
      return { it: it, x: r * Math.sin(ang), y: -r * Math.cos(ang) };
    });
    // group overlapping points: the most serious item anchors a group, so it is never hidden under a lesser one
    placed.sort(function (a, b) { return rank(b.it) - rank(a.it) || b.it.t - a.it.t; });
    var groups = [];
    placed.forEach(function (p) {
      var g = null;
      for (var i = 0; i < groups.length; i++) { var dx = groups[i].x - p.x, dy = groups[i].y - p.y; if (dx * dx + dy * dy < GROUP_R * GROUP_R) { g = groups[i]; break; } }
      if (g) g.m.push(p.it); else groups.push({ x: p.x, y: p.y, m: [p.it] });
    });
    groups.reverse();   // the most serious are drawn last, on top
    function showTip(grp, html) {
      tip.textContent = ""; html(tip);
      var bb = box.getBoundingClientRect(), pb = grp.getBoundingClientRect();
      var cx = pb.left - bb.left + pb.width / 2, cy = pb.top - bb.top;
      tip.style.left = Math.min(Math.max(cx - 130, 0), Math.max(bb.width - 260, 0)) + "px";
      tip.classList.add("show"); grp.classList.add("on");
      tip.style.top = Math.max(cy - tip.offsetHeight - 10, 0) + "px";
    }
    groups.forEach(function (g) {
      var lead = g.m[0], sv = sevOf(lead), col = sv ? R.RADAR_SEV[sv] : "#D7AE6E";
      var kev = g.m.some(function (it) { return it.kev; });
      var grp = svg("g", { "class": "blip", transform: "translate(" + g.x.toFixed(2) + " " + g.y.toFixed(2) + ")", tabindex: "0", role: "button" });
      function hide() { tip.classList.remove("show"); grp.classList.remove("on"); }
      if (g.m.length === 1) {
        var it = lead, size = !sv ? 1.7 : sv === "critical" ? 3.6 : sv === "high" ? 2.7 : 2.1;
        grp.setAttribute("aria-label", it.title);
        if (topIds[it.id]) grp.appendChild(svg("circle", { r: size, fill: col, "class": "pulse" }));
        grp.appendChild(svg("circle", { r: size, fill: col, "class": "core" }));
        if (it.kev) grp.appendChild(svg("circle", { r: size + 2, stroke: col, "class": "kev-ring" }));
        grp.appendChild(svg("circle", { r: Math.max(size + 3, 6), fill: "transparent" }));
        var show = function () {
          showTip(grp, function (t) {
            var b = el("b", null, R.titleOf(it)); b.dir = R.dirOf(b.textContent); t.appendChild(b);
            t.appendChild(document.createTextNode((sv ? SEV[sv] + (it.score != null ? " " + Number(it.score).toFixed(1) : "") : TYPES[it.type])
              + (it.kev ? R.comma + L("ثبت استغلالها", "known exploited") : "") + R.comma + R.timeF.format(it.t) + " (" + R.ago(it.t) + ")"));
          });
        };
        var act = function () { hide(); if (it.type === "vul") R.openDetail(it); else focusItem(it.id); };
      } else {
        var n = g.m.length, rr = Math.min(4.6 + Math.sqrt(n) * 1.2, 9);
        grp.setAttribute("aria-label", R.en ? n + " items close together" : R.count(n, "عنصر واحد", "عنصران", "عناصر", "عنصراً") + " متقاربة");
        grp.appendChild(svg("circle", { r: rr, fill: col, "class": "grp-bg" }));
        grp.appendChild(svg("circle", { r: rr, stroke: col, "class": "grp-ring" }));
        if (kev) grp.appendChild(svg("circle", { r: rr + 2, stroke: "#FF6B66", "class": "kev-ring" }));
        var tx = svg("text", { "class": "grp-n", y: "0.35" }); tx.textContent = n > 99 ? "99+" : String(n); grp.appendChild(tx);
        var show = function () {
          var crit = g.m.filter(function (it) { return sevOf(it) === "critical"; }).length, k = g.m.filter(function (it) { return it.kev; }).length;
          showTip(grp, function (t) {
            t.appendChild(el("b", null, R.en ? n + " items close together" : R.count(n, "عنصر واحد", "عنصران", "عناصر", "عنصراً") + " متقاربة"));
            t.appendChild(document.createTextNode((crit ? (R.en ? crit + " critical" : "منها " + nf.format(crit) + " حرجة") + R.comma : "")
              + (k ? (R.en ? k + " known exploited" : nf.format(k) + " ثبت استغلالها") + R.comma : "") + L("اضغط لعرضها", "click to list them")));
          });
        };
        var act = function () { hide(); var bb = box.getBoundingClientRect(), pb = grp.getBoundingClientRect(); openPop(g.m, pb.left - bb.left + pb.width / 2, pb.top - bb.top + pb.height / 2); };
      }
      grp.addEventListener("mouseenter", show); grp.addEventListener("mouseleave", hide);
      grp.addEventListener("focus", show); grp.addEventListener("blur", hide);
      grp.addEventListener("click", function (e) { e.stopPropagation(); act(); });
      grp.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); act(); } });
      bl.appendChild(grp);
    });
    // counts always describe the real data in the window, then what is drawn
    var crit = inWin.filter(function (it) { return sevOf(it) === "critical"; }).length;
    var head = R.en ? inWin.length + " items in the last 24 hours" + (crit ? ", " + crit + " critical" : "")
      : nf.format(inWin.length) + " عنصراً في آخر 24 ساعة" + (crit ? "، منها " + nf.format(crit) + " حرجة" : "");
    var shown = pts.length === inWin.length ? "" : (R.en ? ". Showing " + pts.length + (rmode === "key" ? " (critical, high or exploited)" : " (vulnerabilities)")
      : ". يظهر منها " + nf.format(pts.length) + (rmode === "key" ? " (الحرجة والعالية والمستغلة)" : " (الثغرات)"));
    $("radar-count").textContent = head + shown + (groups.length < pts.length ? (R.en ? ", drawn as " + groups.length + " marks" : "، مرسومة في " + nf.format(groups.length) + " علامة") : "");
    $("radar-cap").textContent = R.en
      ? "Radar map of the last 24 hours, newest at the center: " + head + ". Overlapping items are grouped with their count; activate a group to list them."
      : "خريطة رادار لآخر 24 ساعة، الأحدث في المركز: " + head + ". العناصر المتداخلة مجمّعة وعددها داخلها، واضغط المجموعة لعرضها.";
  }

  // ---------- الأحداث
  var deb;
  $("q").addEventListener("input", function (e) {
    clearTimeout(deb);
    $("q-clear").hidden = !e.target.value; $("q-kbd").hidden = !!e.target.value;
    deb = setTimeout(function () {
      st.q = e.target.value.replace(/[\u0000-\u001f<>]/g, "").trim().slice(0, 80);
      if (st.q) loadDet();   // البحث يشمل الوصف الأصلي، فنحمّله عند أول بحث
      update();
    }, 160);
  });
  $("q").addEventListener("keydown", function (e) { if (e.key === "Escape" && this.value) { this.value = ""; st.q = ""; update(); } });
  // "/" jumps to the search box from anywhere on the page (not while typing in a field)
  document.addEventListener("keydown", function (e) {
    if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey) return;
    var t = e.target; if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) return;
    if (document.querySelector("dialog[open]")) return;
    e.preventDefault(); $("q").focus(); $("q").select();
  });
  var tt = $("to-top"), ttOn = false;
  window.addEventListener("scroll", function () {
    var on = window.scrollY > 1400; if (on === ttOn) return; ttOn = on; tt.hidden = !on;
  }, { passive: true });
  tt.onclick = function () { window.scrollTo({ top: 0, behavior: R.reduced ? "auto" : "smooth" }); setTimeout(function () { $("q").focus({ preventScroll: true }); }, R.reduced ? 0 : 450); };
  $("q-clear").onclick = function () { $("q").value = ""; st.q = ""; update(); $("q").focus(); };
  $("clear").onclick = clearAll;
  $("newonly").onclick = function () { st.newOnly = !st.newOnly; update(); };
  $("more").onclick = function () { st.shown += PAGE; update(true); };
  $("sort").onchange = function () { st.sort = SORTS[this.value] ? this.value : "new"; update(); };
  // saving or marking from a card or the details window refreshes the lists (keeps the reader's place)
  document.addEventListener("radar-marks", function () { if (all.length) { renderSide(); renderFeed(); } });
  // تصدير النتائج المعروضة حالياً (بكل فلاترها وترتيبها) إلى تقرير PDF
  function scopeText() {
    var p = [];
    if (st.type) p.push(pick(KINDS, st.type) ? pick(KINDS, st.type)[1] : TYPES[st.type]);
    if (st.sev) p.push(L("الخطورة: ", "Severity: ") + SEV[st.sev]);
    if (st.stat) p.push(pick(STATS, st.stat)[1]);
    if (st.my) p.push(pick(MINE, st.my)[1]);
    if (st.risk) p.push(R.RISK[st.risk]);
    if (st.since) p.push(RANGES.filter(function (r) { return r[0] === st.since; })[0][1]);
    if (st.q) p.push(L("بحث: «", "Search: “") + st.q + L("»", "”"));
    if (st.newOnly) p.push(L("الجديد فقط", "New only"));
    p.push(st.sort === "risk" ? L("مرتبة حسب درجة الخطر", "sorted by risk score") : st.sort === "imp" ? L("مرتبة حسب الخطورة", "sorted by severity") : st.sort === "old" ? L("الأقدم أولاً", "oldest first") : L("الأحدث أولاً", "newest first"));
    return (filtering() ? "" : L("كل ما في الموقع، ", "Everything on the site, ")) + p.join(R.comma);
  }
  $("export").onclick = function () {
    var list = sorted(filtered());
    if (!list.length) { $("result").textContent = L("لا توجد نتائج لتصديرها.", "There are no results to export."); return; }
    R.printReport(list, { genAt: genAt, scope: scopeText(),
      title: list.every(function (it) { return it.type === "vul"; }) ? L("تقرير الثغرات الأمنية", "Security vulnerability report") : L("تقرير نتائج البحث", "Search results report") });
  };
  var ft = $("filters-toggle"), fp = $("filter-panel");
  ft.onclick = function () { var open = ft.getAttribute("aria-expanded") !== "true"; ft.setAttribute("aria-expanded", String(open)); fp.classList.toggle("closed", !open); };
  window.addEventListener("hashchange", function () {
    if (!all.length || location.hash.indexOf("#i-") === 0) return;
    if (!R.openFromHash(byId)) R.closeDetail();
    readHash(); if (st.q) loadDet(); update();
  });

  // التفاصيل (الوصف الأصلي): للبحث، وهي نص العنصر بالإنجليزية
  var detLoading = false;
  function loadDet() {
    if (det || detLoading) return;
    detLoading = true;
    R.loadDetails().then(function (d) { det = d; update(true); }).catch(function () { detLoading = false; });
  }

  // ---------- التحميل
  radarGrid(); renderSugg();
  $("feed").setAttribute("aria-busy", "true");
  R.load().then(function (d) {
    genAt = d.genAt; all = d.items; byId = {};
    all.forEach(function (it) { byId[it.id] = it; });
    // «آخر زيارة» تُثبَّت طوال الجلسة: إعادة تحميل الصفحة لا تمسح علامات «جديد»
    var base = null;
    try { base = sessionStorage.getItem("radar-visit-base"); } catch (e) {}
    if (base === null) {
      base = R.store("radar-last-visit") || "0";
      try { sessionStorage.setItem("radar-visit-base", base); } catch (e) {}
    }
    lastVisit = Number(base) > 0 ? Number(base) : null;
    R.store("radar-last-visit", String(Date.now()));
    readHash(); renderNow(); renderKpis(); renderToday(); renderExplore(); renderSugg(); renderRadar(); update(true);
    if (R.en || st.q) loadDet();
    // إذا فُتحت الصفحة برابط عنصر (#i-...) ننتقل إليه
    if (location.hash.indexOf("#i-") === 0) focusItem(decodeURIComponent(location.hash.slice(3)));
    else if (!R.openFromHash(byId) && R.hashParams().get("type")) setTimeout(function () { $("main").scrollIntoView({ block: "start" }); }, 0);   // arrived from the sections button
    R.warmDetail();
  }).catch(function (err) {
    $("now").textContent = ""; $("lede").textContent = L("تعذّر تحميل آخر البيانات.", "Could not load the latest data.");
    $("updated").textContent = L("تعذّر قراءة وقت آخر تحديث.", "Could not read the last update time.");
    var ld = $("radar-load"); if (ld) ld.textContent = L("لا توجد بيانات", "No data");
    R.errorNotice($("feed"), err, function () { location.reload(); });
  });
})();
