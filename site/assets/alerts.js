/* رادار التقنية: مركز التنبيهات */
(function () {
  "use strict";
  var R = window.Radar, $ = R.$, el = R.el, nf = R.nf, L = R.L;
  var PAGE = 50;
  // كل تبويب قاعدة مستقلة: الاستغلال من CISA، والحرجة والعالية من درجة CVSS وحدها
  var TABS = [
    { k: "all", label: L("كل التنبيهات", "All alerts"), c: "var(--brass)", test: function (it) { return it.kev || it.severity === "critical" || it.severity === "high"; },
      explain: L("كل ثغرة ثبت استغلالها، أو درجتها 7 فأكثر.", "Every known-exploited vulnerability, or any scored 7 or higher.") },
    { k: "risk", label: L("خطر حرج أو عالٍ (70+)", "Critical or high risk (70+)"), c: "var(--s-high)", test: function (it) { return it.risk != null && it.risk >= 70; },
      explain: L("درجة الخطر 70 من 100 فأكثر: أولوية تصرف يحسبها الرادار من CVSS وثبوت الاستغلال ومعلومات الاستغلال المنشورة وعمر الثغرة وتوفر الإصلاح.", "Risk score 70 or more out of 100: a priority the radar computes from CVSS, confirmed exploitation, public exploit information, age and patch availability.") },
    { k: "kev", label: L("ثبت استغلالها", "Known exploited"), c: "var(--s-critical)", test: function (it) { return it.kev; },
      explain: L("أدرجتها وكالة CISA الأمريكية في قائمة الثغرات التي ثبت أن المهاجمين استغلوها فعلاً. أياً كانت درجتها، هذه أولوية التحديث الأولى.", "Listed by the US agency CISA as vulnerabilities attackers have actually exploited. Whatever their score, these are the first to patch.") },
    { k: "critical", label: L("حرجة (CVSS 9 فأكثر)", "Critical (CVSS 9+)"), c: "var(--s-critical)", test: function (it) { return it.severity === "critical"; },
      explain: L("درجتها في NVD من 9 إلى 10. لا يعني هذا أنها مستغلة، راجع عمود «الاستغلال».", "Scored 9 to 10 by NVD. That does not mean it is exploited; check the Exploitation column.") },
    { k: "high", label: L("عالية (CVSS 7 إلى 8.9)", "High (CVSS 7 to 8.9)"), c: "var(--s-high)", test: function (it) { return it.severity === "high"; },
      explain: L("أولوية عالية: درجتها في NVD من 7 إلى 8.9.", "High priority: scored 7 to 8.9 by NVD.") }
  ];
  // [UX] fix-status filter: reads the same fields as every other page (it.fix, from the pipeline). "no_fix" only ever comes
  // from an explicit official statement, so its count is usually 0 and that is shown honestly.
  var FIXES = [["", L("الكل", "All")], ["fixed", L("صدر لها إصلاح موثّق", "Documented fix")], ["workaround", L("يتوفر حل مؤقت", "Workaround")],
    ["no_fix", L("لم يصدر إصلاح (بتصريح رسمي)", "No fix yet (officially stated)")], ["unknown", L("حالة الإصلاح غير معروفة", "Fix status unknown")]];
  var FIX_RANK = { fixed: 3, workaround: 2, no_fix: 1, unknown: 0 };
  var all = [], byId = {}, st = { tab: "all", fx: "", sort: "new", shown: PAGE };

  function readHash() {
    var p = R.hashParams();
    st.tab = TABS.some(function (t) { return t.k === p.get("tab"); }) ? p.get("tab") : "all";
    st.sort = ({ imp: 1, risk: 1, fix: 1 })[p.get("sort")] ? p.get("sort") : "new";
    st.fx = FIXES.some(function (f) { return f[0] && f[0] === p.get("fx"); }) ? p.get("fx") : "";
  }
  function writeHash() {
    var p = new URLSearchParams();
    if (st.tab !== "all") p.set("tab", st.tab);
    if (st.sort !== "new") p.set("sort", st.sort);
    if (st.fx) p.set("fx", st.fx);
    var v = R.hashParams().get("v"); if (v) p.set("v", v);
    R.setHash(p);
  }
  function cmp() {
    if (st.sort === "fix") return function (a, b) { return FIX_RANK[b.fix] - FIX_RANK[a.fix] || R.riskRank(b) - R.riskRank(a) || b.t - a.t; };
    return st.sort === "risk" ? function (a, b) { return R.riskRank(b) - R.riskRank(a) || R.rank(b) - R.rank(a) || b.t - a.t; }
      : st.sort === "imp" ? function (a, b) { return R.rank(b) - R.rank(a) || b.t - a.t; } : function (a, b) { return b.t - a.t; };
  }
  function sortName() { return st.sort === "fix" ? L("توفر الإصلاح", "fix availability") : st.sort === "risk" ? L("درجة الخطر", "risk score") : st.sort === "imp" ? L("الخطورة", "severity") : L("التاريخ", "date"); }
  function tabOf(k) { return TABS.filter(function (t) { return t.k === k; })[0]; }

  function renderTabs() {
    var box = $("tabs"); box.textContent = "";
    TABS.forEach(function (t) {
      var n = all.filter(t.test).length;
      var b = el("button", "a-tab"); b.type = "button"; b.style.setProperty("--c", t.c);
      b.setAttribute("aria-pressed", String(st.tab === t.k));
      b.appendChild(el("b", null, nf.format(n))); b.appendChild(el("span", null, t.label));
      b.onclick = function () { st.tab = t.k; update(); };
      box.appendChild(b);
    });
    $("explain").textContent = tabOf(st.tab).explain;
    // fix-status chips: counts are taken inside the current tab, so each number equals the rows you get
    var fb = $("fixes"); fb.textContent = "";
    var inTab = all.filter(tabOf(st.tab).test);
    FIXES.forEach(function (f) {
      var n = f[0] ? inTab.filter(function (it) { return it.fix === f[0]; }).length : inTab.length;
      var b = el("button", "filter"); b.type = "button"; b.setAttribute("aria-pressed", String(st.fx === f[0]));
      b.appendChild(el("span", null, f[1])); b.appendChild(el("span", "n", nf.format(n)));
      b.disabled = !n && st.fx !== f[0];
      if (f[0] === "no_fix") b.title = L("نعرضها فقط حين يصرّح مصدر رسمي بعدم وجود إصلاح", "Shown only when an official source states there is no fix");
      b.onclick = function () { st.fx = f[0]; update(); };
      fb.appendChild(b);
    });
  }
  function listNow() { var t = tabOf(st.tab); return all.filter(function (it) { return t.test(it) && (!st.fx || it.fix === st.fx); }).sort(cmp()); }

  function row(it) {
    var sv = R.sevOf(it), cv = R.splitCve(it), tr = el("tr", "row");
    tr.style.setProperty("--c", "var(--s-" + sv + ")");
    tr.onclick = function (e) { if (e.target.closest("a")) return; R.openDetail(it); };
    var td = el("td", "c-id"), a = el("a", null, null);
    a.appendChild(el("bdi", null, cv.id || it.id)); a.href = "#v=" + encodeURIComponent(it.id);
    a.onclick = function (e) { e.preventDefault(); R.openDetail(it); };
    td.appendChild(a);
    var p = el("p", null, !R.en && it.summary && it.sumSrc === "llm" ? it.summary : (cv.rest || "")); p.setAttribute("dir", "auto"); td.appendChild(p);
    var lk = el("span", "c-links");
    var dl = el("a", null, L("التفاصيل وحالة الإصلاح", "Details and fix status")); dl.href = "#v=" + encodeURIComponent(it.id);
    dl.onclick = function (e) { e.preventDefault(); R.openDetail(it); }; lk.appendChild(dl);
    lk.appendChild(R.link(el("a", null, L("المصدر الرسمي (NVD)", "Official source (NVD)")), "https://nvd.nist.gov/vuln/detail/" + encodeURIComponent(cv.id || it.id)));
    td.appendChild(lk);
    tr.appendChild(td);
    function cell(cls, label, content) {
      var c = el("td", cls); c.dataset.label = label;
      if (typeof content === "string") c.textContent = content; else c.appendChild(content);
      tr.appendChild(c); return c;
    }
    cell("c-sys", L("المنتج", "Product"), el("bdi", it.system && it.system !== R.UNSPEC ? null : "muted", R.sysName(it.system)));
    var scw = el("span", "c-sc"); scw.appendChild(el("b", null, it.score != null ? Number(it.score).toFixed(1) : "—"));
    var sp = el("span", "pill", R.SEV[sv]); sp.style.setProperty("--c", "var(--s-" + sv + ")"); sp.dataset.sev = sv; scw.appendChild(sp);
    cell("c-score", L("CVSS والخطورة", "CVSS and severity"), scw);
    cell("c-risk", L("درجة الخطر", "Risk"), R.riskBadge(it));
    cell("c-kev", L("الاستغلال", "Exploitation"), R.statusPill("expl", it, true));
    cell("c-fix", L("الإصلاح", "Fix"), R.statusPill("fix", it, true));
    cell("c-src", L("المصدر", "Source"), el("bdi", null, R.srcName(it.source)));
    var d = el("time", null, R.fmtDate(it.date) || "—"); if (it.t) d.dateTime = new Date(it.t).toISOString();
    // لعناصر قائمة CISA التاريخ هو تاريخ إدراجها في القائمة
    d.title = R.dateLabel(it);
    cell("c-date", R.dateLabel(it), d);
    return tr;
  }

  function renderRows() {
    var t = tabOf(st.tab);
    var list = listNow();
    var body = $("rows"), state = $("state"); body.textContent = ""; state.textContent = "";
    $("cap").textContent = R.en ? t.label + ", " + list.length + " vulnerabilities, sorted by " + sortName()
      : t.label + "، " + nf.format(list.length) + " ثغرة، مرتبة حسب " + sortName();
    $("count").textContent = st.fx ? L("المعروض: ", "Showing: ") + (R.en ? list.length + " vulnerabilities" : R.count(list.length, "ثغرة واحدة", "ثغرتان", "ثغرات", "ثغرة")) : "";
    if (!list.length) {
      var e = el("div", "empty"); e.appendChild(el("b", null, st.fx ? L("لا ثغرات بهذه الحالة في هذا التصنيف. ", "No vulnerabilities with this status in this category. ") : L("لا توجد ثغرات في هذا التصنيف الآن. ", "No vulnerabilities in this category right now. ")));
      e.appendChild(document.createTextNode(L("الرادار يتحدث كل ساعة.", "The radar updates hourly.")));
      state.appendChild(e);
    }
    var frag = document.createDocumentFragment();
    list.slice(0, st.shown).forEach(function (it) { frag.appendChild(row(it)); });
    body.appendChild(frag);
    if (list.length > st.shown) {
      var m = el("button", "btn a-more", L("عرض المزيد (", "Show more (") + nf.format(list.length - st.shown) + L(" متبقية)", " left)")); m.type = "button";
      m.onclick = function () { st.shown += PAGE; renderRows(); };
      state.appendChild(m);
    }
    document.querySelectorAll(".sort button").forEach(function (b) { b.setAttribute("aria-pressed", String(b.dataset.sort === st.sort)); });
  }

  function update() { st.shown = PAGE; renderTabs(); renderRows(); writeHash(); }

  // ---------- سجل الرسائل المرسلة (من events.json)
  function renderSent() {
    var box = $("sent");
    fetch("events.json", { cache: "no-cache" }).then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); }).then(function (d) {
      var evs = (d && Array.isArray(d.events) ? d.events : []).filter(function (e) { return e && e.kind === "alert" && typeof e.ts === "string"; });
      // الرسالة الواحدة قد تذكر عدة ثغرات (رسالة الملخص)، فنجمع الأحداث المتقاربة في الوقت نفسه
      var groups = [];
      evs.forEach(function (e) {
        var t = Date.parse(e.ts); if (!t) return;
        var g = groups[groups.length - 1];
        if (g && Math.abs(g.t - t) < 5 * 6e4) g.ids.push(e.id); else groups.push({ t: t, ids: [e.id] });
      });
      box.textContent = "";
      if (!groups.length) {
        var since = Date.parse(d && d.logged_since);
        box.appendChild(el("li", "empty", L("لم يُرسل أي تنبيه", "No alert has been sent") + (since ? L(" منذ بدأنا تسجيل التنبيهات في ", " since we started logging alerts on ") + R.dateF.format(since) : "") + "."));
        return;
      }
      groups.slice(0, 15).forEach(function (g) {
        var li = el("li"), tm = el("time", null, R.at(g.t)); tm.dateTime = new Date(g.t).toISOString();
        li.appendChild(tm);
        var ids = el("div", "ids");
        g.ids.slice(0, 12).forEach(function (id) {
          var it = byId[id], a = el("a", null, null); a.appendChild(el("bdi", null, id));
          if (it) { a.href = "#v=" + encodeURIComponent(id); a.onclick = function (e) { e.preventDefault(); R.openDetail(it); }; }
          else R.link(a, "https://nvd.nist.gov/vuln/detail/" + encodeURIComponent(id));
          ids.appendChild(a);
        });
        if (g.ids.length > 12) ids.appendChild(el("span", "muted", L("و", "and ") + nf.format(g.ids.length - 12) + L(" أخرى", " more")));
        li.appendChild(ids); box.appendChild(li);
      });
    }).catch(function () {
      box.textContent = ""; box.appendChild(el("li", "empty", L("تعذّر تحميل سجل الرسائل.", "Could not load the message log.")));
    });
  }

  document.querySelectorAll(".sort button").forEach(function (b) { b.onclick = function () { st.sort = b.dataset.sort; update(); }; });
  var genAt = null;
  $("export").onclick = function () {
    var t = tabOf(st.tab), list = listNow();
    R.printReport(list, { genAt: genAt, title: L("تقرير التنبيهات الأمنية", "Security alerts report"),
      scope: t.label + R.comma + (st.fx ? FIXES.filter(function (f) { return f[0] === st.fx; })[0][1] + R.comma : "") + (st.sort === "new" ? L("الأحدث أولاً", "newest first") : L("مرتبة حسب ", "sorted by ") + sortName()) });
  };
  window.addEventListener("hashchange", function () { if (!all.length) return; if (!R.openFromHash(byId)) R.closeDetail(); readHash(); update(); });

  R.load().then(function (d) {
    genAt = d.genAt;
    all = d.items.filter(function (it) { return it.type === "vul"; });
    all.forEach(function (it) { byId[it.id] = it; });
    readHash(); update(); R.openFromHash(byId); renderSent();
  }).catch(function (err) {
    $("rows").textContent = ""; $("tabs").textContent = "";
    R.errorNotice($("state"), err, function () { location.reload(); });
    $("sent").textContent = "";
  });
})();
