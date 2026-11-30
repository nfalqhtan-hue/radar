/* رادار التقنية: نسخة العرض. Radar, search, top vulnerabilities, updates and news, how it works, and an arrow-key
   presentation mode, all from a frozen snapshot of the real data (snap.js via shim.js). The radar and the cards reuse the
   main site's code and classes (home.js), so they look and behave the same. */
(function () {
  "use strict";
  var R = window.Radar, $ = R.$, el = R.el, svg = R.svg, nf = R.nf, L = R.L;
  var TYPES = R.TYPES, SEV = R.SEV, sevOf = R.sevOf, rank = R.rank;
  var WINDOW_H = 24, NOW_N = 4, RES_N = 6;
  var SNAPD = (window.SNAP || {})["data.json"] || {};
  var genAt = Date.parse(SNAPD.generated_at) || Date.now();
  var all = [], byId = {}, topIds = {}, det = null;

  // ---------- the snapshot moment replaces "last updated"; relative times are counted from it
  function snapLabel() { return R.dateF.format(genAt) + "، الساعة " + R.timeF.format(genAt); }
  R.status = function (state) {
    var s = $("status"), t = $("status-text"); if (!s) return;
    s.classList.remove("loading", "stale", "down", "warn");
    if (state === "loading") { s.classList.add("loading"); t.textContent = "جارٍ التحميل"; return; }
    if (state === "error") { s.classList.add("down"); t.textContent = "تعذّر التحميل"; return; }
    t.textContent = "لقطة حقيقية: " + snapLabel();
    s.title = "بيانات حقيقية من رادار التقنية، مجمّدة من هذه اللحظة ولا تتحدّث. الأوقات النسبية محسوبة من لحظة اللقطة.";
  };
  var shift = Date.now() - genAt, ago0 = R.ago;
  R.ago = function (d) { return ago0(d + shift); };
  R.dayLabel = function (t) { return R.dateF.format(t); };
  function ageH(it) { return (genAt - it.t) / 36e5; }
  function hash(s) { var h = 2166136261; for (var i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return (h >>> 0) / 4294967296; }
  function go(node, block) { node.scrollIntoView({ behavior: R.reduced ? "auto" : "smooth", block: block || "start" }); }

  // ---------- cards (same markup as the main feed)
  function sevPill(it) {
    var sv = sevOf(it), p = el("span", "pill", SEV[sv] + (it.score != null ? " " + Number(it.score).toFixed(1) : ""));
    p.style.setProperty("--c", "var(--s-" + sv + ")"); p.title = "خطورة CVSS من NVD"; return p;
  }
  function item(it) {
    var sv = sevOf(it), cv = R.splitCve(it), title = cv.rest || it.title;
    var text = it.summary && !/^ثغرة أمنية خطورتها/.test(it.summary) ? it.summary : "";
    var art = el("article", "item" + (text ? "" : " compact"));
    art.style.setProperty("--c", sv ? "var(--s-" + sv + ")" : it.type === "upd" ? (it.action ? "var(--s-critical)" : "var(--s-low)") : "var(--s-news)");
    var top = el("div", "item-top");
    top.appendChild(el("span", "tag", it.type === "upd" ? R.UTYPE[it.utype] : TYPES[it.type] || "أخرى"));
    if (cv.id) top.appendChild(el("bdi", "cve", cv.id));
    if (sv) { top.appendChild(sevPill(it)); top.appendChild(R.riskBadge(it)); }
    if (it.type === "upd" && it.action) top.appendChild(el("span", "pill kev", "تحتاج تصرفاً"));
    var tm = el("time", "time", R.fmtDate(it.date) || R.dateF.format(it.t)); tm.dateTime = new Date(it.t).toISOString(); top.appendChild(tm);
    art.appendChild(top);
    var h = el("h3"); h.setAttribute("dir", "auto");
    var url = R.safeUrl(it.link);
    if (it.type === "vul") { var da = el("a", null, title); da.href = "#v=" + encodeURIComponent(it.id); da.onclick = function (e) { e.preventDefault(); R.openDetail(it); }; h.appendChild(da); }
    else if (url) h.appendChild(R.link(el("a", null, title), url)); else h.textContent = title;
    art.appendChild(h);
    if (text) {
      var p = el("p", "sum"); p.setAttribute("dir", "auto");
      if (it.sumSrc === "llm") { var tg = el("span", "src-tag", "ملخص آلي"); tg.title = "كتبه نموذج لغوي (Qwen3) واجتاز فحص الجودة، وقد يخطئ"; p.appendChild(tg); }
      p.appendChild(document.createTextNode(text)); art.appendChild(p);
    }
    if (it.type === "vul") { var sr = el("div", "item-status"); sr.appendChild(R.statusPill("expl", it, true)); sr.appendChild(R.statusPill("fix", it, true)); art.appendChild(sr); }
    var foot = el("div", "item-foot");
    if (it.type === "upd") {
      var us = el("span"); us.appendChild(document.createTextNode("الشركة: ")); us.appendChild(el("bdi", null, it.system)); foot.appendChild(us);
      if (it.fixed) { var uf = el("span"); uf.appendChild(document.createTextNode("الإصدار المصحح: ")); var fv = el("bdi", null, it.fixed); fv.setAttribute("dir", "ltr"); uf.appendChild(fv); foot.appendChild(uf); }
    } else if (it.system) { var s = el("span"); s.appendChild(document.createTextNode("المنتج: ")); s.appendChild(el("bdi", null, R.sysName(it.system))); foot.appendChild(s); }
    var src = el("span"); src.appendChild(document.createTextNode("المصدر: ")); src.appendChild(el("bdi", null, R.srcName(it.source))); foot.appendChild(src);
    var acts = el("span", "item-links");
    if (it.type === "vul") { var dl = el("a", null, "التفاصيل وحالة الإصلاح"); dl.href = "#v=" + encodeURIComponent(it.id); dl.onclick = function (e) { e.preventDefault(); R.openDetail(it); }; acts.appendChild(dl); }
    if (url) acts.appendChild(R.link(el("a", null, it.type === "vul" ? "المصدر الرسمي (NVD)" : it.type === "upd" ? "نشرة الشركة" : "اقرأ الخبر من مصدره"), url));
    foot.appendChild(acts); art.appendChild(foot);
    return art;
  }

  // ---------- search (same rules as the main site: every word must appear; Arabic and English names count as one)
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
      it._hay = R.norm([it.id, it.title, it.summary, it.system, R.srcName(it.source), it.source, TYPES[it.type], x ? x.text : ""].join(" "));
      it._hayDet = !!det;
    }
    return it._hay;
  }
  function terms(qs) {
    var q = " " + R.norm(qs).replace(/\s+/g, " ").trim() + " ", out = [];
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
  function search(qs) {
    var tq = terms(qs); if (!tq.length) return [];
    return all.filter(function (it) { var h = hay(it); return tq.every(function (t) { return hit(h, t); }); })
      .sort(function (a, b) { return R.riskRank(b) - R.riskRank(a) || rank(b) - rank(a) || b.t - a.t; });
  }
  var shown = RES_N, lastList = [], lastHead = "";
  function showResults(list, head, keepScroll) {
    var box = $("results"); box.textContent = ""; lastList = list; lastHead = head;
    if (head == null) { box.hidden = true; return; }
    box.hidden = false;
    var hd = el("div", "dm-res-head"); hd.appendChild(el("p", "dm-res-count", head));
    var x = el("button", "link-btn", "إغلاق النتائج"); x.type = "button"; x.onclick = clearSearch; hd.appendChild(x);
    box.appendChild(hd);
    if (!list.length) {
      var e = el("p", "dm-res-empty", "ما لقينا شي بهذي الكلمات في اللقطة. جرّب اسم منتج مثل Chrome، أو رقم CVE، أو كلمة مثل «فدية».");
      box.appendChild(e); return;
    }
    var grid = el("div", "dm-res-list");
    list.slice(0, shown).forEach(function (it) { grid.appendChild(item(it)); });
    box.appendChild(grid);
    if (list.length > shown) {
      var m = el("button", "more", "اعرض " + nf.format(Math.min(RES_N, list.length - shown)) + " نتائج أخرى من " + nf.format(list.length - shown)); m.type = "button";
      m.onclick = function () { shown += RES_N; showResults(lastList, lastHead, true); };
      box.appendChild(m);
    }
    if (!keepScroll) go(box, "nearest");
  }
  function clearSearch() { $("q").value = ""; $("q-clear").hidden = true; shown = RES_N; showResults([], null); }
  var qT = null;
  function runSearch() {
    var v = $("q").value.trim(); $("q-clear").hidden = !v; shown = RES_N;
    if (!v) { showResults([], null); return; }
    var list = search(v);
    showResults(list, list.length ? R.count(list.length, "نتيجة واحدة", "نتيجتان", "نتائج", "نتيجة") + " لـ «" + v + "»، الأخطر أولاً" : "لا نتائج لـ «" + v + "»");
  }
  $("q").addEventListener("input", function () { clearTimeout(qT); qT = setTimeout(runSearch, 160); });
  $("q").addEventListener("keydown", function (e) { if (e.key === "Escape") { clearSearch(); $("q").blur(); } if (e.key === "Enter") { clearTimeout(qT); runSearch(); } });
  $("q").addEventListener("focus", function () { if (!det) R.loadDetails().then(function (d) { det = d; }, function () {}); });
  $("q-clear").onclick = function () { clearSearch(); $("q").focus(); };
  document.addEventListener("keydown", function (e) {
    if (e.key === "/" && !/^(INPUT|TEXTAREA|SELECT)$/.test((document.activeElement || {}).tagName || "") && !document.querySelector("dialog[open]")) { e.preventDefault(); $("q").focus(); }
  });
  function renderSugg() {
    var box = $("q-sugg"); box.textContent = "";
    var out = ["Chrome", "برامج الفدية", "Microsoft", "تسريب", "Windows", "Linux", "Apple", "CVE"].filter(function (s) { return search(s).length; }).slice(0, 4);
    out.forEach(function (s) {
      var b = el("button", "sugg", s); b.type = "button"; if (/^[A-Za-z]/.test(s)) b.setAttribute("dir", "ltr");
      b.onclick = function () { $("q").value = s; runSearch(); };
      box.appendChild(b);
    });
  }

  // ---------- key figures (each one lists its items under the search)
  function renderKpis() {
    var vul = all.filter(function (it) { return it.type === "vul"; });
    var byRisk = function (a, b) { return R.riskRank(b) - R.riskRank(a) || b.t - a.t; };
    var rows = [
      [vul.filter(function (it) { return it.severity === "critical"; }), "ثغرة حرجة", "critical"],
      [vul.filter(function (it) { return it.expl === "confirmed"; }), "ثبت استغلالها فعلياً", "critical"],
      [vul.filter(function (it) { return it.fix === "fixed"; }), "صدر لها إصلاح موثّق", "low"],
      [all.filter(function (it) { return it.type === "upd"; }), "تحديث أمني من الشركات", "news"]
    ];
    var ul = $("kpis"); ul.textContent = "";
    rows.forEach(function (r) {
      var li = el("li"), b = el("button", "kpi"); b.type = "button"; b.style.setProperty("--c", "var(--s-" + r[2] + ")");
      b.appendChild(el("b", "num", nf.format(r[0].length))); b.appendChild(el("span", null, r[1]));
      b.title = "اعرضها";
      b.onclick = function () { $("q").value = ""; $("q-clear").hidden = true; shown = RES_N; showResults(r[0].slice().sort(byRisk), r[1] + ": " + nf.format(r[0].length) + "، الأخطر أولاً"); };
      li.appendChild(b); ul.appendChild(li);
    });
    var up = $("updated"); up.textContent = "";
    up.appendChild(document.createTextNode("بيانات حقيقية من رادار التقنية، مأخوذة "));
    var t = el("time", null, snapLabel()); t.dateTime = new Date(genAt).toISOString(); up.appendChild(t);
    up.appendChild(document.createTextNode(". نسخة العرض ثابتة، والموقع الأساسي يتحدّث كل ساعة."));
  }

  // ---------- the most urgent vulnerabilities (same order as the main site: exploited first, then risk)
  function attention() {
    var seen = {}, c = all.filter(function (it) { return R.isCrit(it) && it.score != null; }).sort(function (a, b) {
      return (b.kev - a.kev) || R.riskRank(b) - R.riskRank(a) || (b.score || 0) - (a.score || 0) || b.t - a.t;
    });
    return c.filter(function (it) { var k = R.splitCve(it).id || it.id; if (seen[k]) return false; seen[k] = 1; return true; });
  }
  function renderNow() {
    var c = attention(), kev = c.filter(function (it) { return it.kev; }).length;
    var lede = $("lede"); lede.textContent = "";
    lede.appendChild(document.createTextNode("مرتبة: "));
    lede.appendChild(el("strong", null, kev ? "ما ثبت استغلاله أولاً" : "الأعلى خطراً أولاً"));
    lede.appendChild(document.createTextNode("، ثم درجة الخطر. اضغط أي بطاقة للتفاصيل والحل."));
    var ol = $("now"); ol.textContent = ""; topIds = {};
    c.slice(0, NOW_N).forEach(function (it) {
      topIds[it.id] = true;
      var sv = sevOf(it), cv = R.splitCve(it);
      var li = el("li"), card = el("article", "ncard" + (it.kev ? " is-kev" : "")); card.style.setProperty("--c", "var(--s-" + sv + ")");
      var sc = el("div", "ncard-score");
      sc.appendChild(el("b", "num", Number(it.score).toFixed(1))); sc.appendChild(el("span", null, "CVSS"));
      card.appendChild(sc);
      var body = el("div", "ncard-body"), hd = el("div", "ncard-top");
      hd.appendChild(el("bdi", "cve", cv.id || it.id));
      var tm = el("time", null, R.fmtDate(it.date)); tm.title = R.dateLabel(it); hd.appendChild(tm);
      body.appendChild(hd);
      var h = el("h3"), a = el("a", null, cv.rest || it.title); a.href = "#v=" + encodeURIComponent(it.id); a.setAttribute("dir", "auto");
      a.onclick = function (e) { e.preventDefault(); R.openDetail(it); };
      h.appendChild(a); body.appendChild(h);
      var pr = el("p", "ncard-prod"); pr.appendChild(el("bdi", null, R.sysName(it.system))); body.appendChild(pr);
      var sts = el("div", "ncard-st"); sts.appendChild(R.statusPill("expl", it, true)); sts.appendChild(R.statusPill("fix", it, true)); sts.appendChild(R.riskBadge(it)); body.appendChild(sts);
      var fx = el("p", "ncard-fix fix-" + it.fix); fx.appendChild(el("b", null, "الحل: "));
      fx.appendChild(document.createTextNode(it.fix === "fixed" ? "صدر إصلاح رسمي، حدّث المنتج من رابط الشركة."
        : it.fix === "workaround" ? "طبّق الحل المؤقت إلى أن يصدر الإصلاح."
        : it.kev ? "طبّق إجراء CISA، وراجع نشرة الشركة للإصدار المصحح." : "راجع نشرة الشركة وحدّث إلى الإصدار المصحح حين يصدر."));
      body.appendChild(fx); card.appendChild(body); li.appendChild(card); ol.appendChild(li);
    });
  }

  // ---------- the radar (same drawing as the main site: newest at the centre, grouped when they overlap)
  function radarGrid() {
    var g = $("grid"); g.textContent = "";
    g.appendChild(svg("circle", { r: 108, "class": "bezel" }));
    for (var d = 0; d < 360; d += 10) {
      var a = d * Math.PI / 180, r1 = d % 30 ? 104 : 101;
      g.appendChild(svg("line", { x1: (r1 * Math.sin(a)).toFixed(2), y1: (-r1 * Math.cos(a)).toFixed(2), x2: (107 * Math.sin(a)).toFixed(2), y2: (-107 * Math.cos(a)).toFixed(2), "class": "tick" }));
    }
    [3, 6, 12, 24].forEach(function (hh) {
      var rr = 100 * Math.sqrt(hh / WINDOW_H);
      g.appendChild(svg("circle", { r: rr, "class": "ring" + (hh === 24 ? " outer" : "") }));
      var t = svg("text", { x: 2, y: (-rr - 1.5).toFixed(1), "class": "ring-label" }); t.textContent = hh + " س"; g.appendChild(t);
    });
    g.appendChild(svg("line", { x1: -100, y1: 0, x2: 100, y2: 0, "class": "axis" }));
    g.appendChild(svg("line", { x1: 0, y1: -100, x2: 0, y2: 100, "class": "axis" }));
  }
  var RMODES = { key: function (it) { return it.type === "vul" && (it.kev || it.severity === "critical" || it.severity === "high"); },
    vul: function (it) { return it.type === "vul"; }, all: function () { return true; } };
  var rmode = "key", GROUP_R = 7.5;
  function radarMode(m) {
    rmode = m;
    document.querySelectorAll("#radar-mode button").forEach(function (b) { b.setAttribute("aria-pressed", String(b.dataset.m === m)); });
    closePop(); renderRadar();
  }
  function act(it) { if (it.type === "vul") R.openDetail(it); else { shown = RES_N; showResults([it], (it.type === "upd" ? "تحديث أمني" : "خبر") + " من الرادار"); } }
  function closePop() { var p = $("radar-pop"); if (!p.hidden) { p.hidden = true; p.textContent = ""; } }
  function openPop(members, x, y) {
    var pop = $("radar-pop"), box = $("radar"); pop.textContent = "";
    var hd = el("div", "rp-head"), h = el("b", null, R.count(members.length, "عنصر واحد", "عنصران", "عناصر", "عنصراً") + " متقاربة");
    h.id = "radar-pop-h"; hd.appendChild(h);
    var x0 = el("button", "rp-close"); x0.type = "button"; x0.setAttribute("aria-label", "إغلاق"); x0.textContent = "×"; x0.onclick = closePop; hd.appendChild(x0);
    pop.appendChild(hd);
    var ul = el("ul");
    members.slice().sort(function (a, b) { return rank(b) - rank(a) || b.t - a.t; }).forEach(function (it) {
      var sv = sevOf(it), li = el("li"), b = el("button", "rp-item"); b.type = "button";
      b.style.setProperty("--c", sv ? "var(--s-" + sv + ")" : "var(--s-news)");
      var t = el("span", "rp-t", R.splitCve(it).rest || it.title); t.setAttribute("dir", "auto"); b.appendChild(t);
      b.appendChild(el("span", "rp-m", (sv ? SEV[sv] + (it.score != null ? " " + Number(it.score).toFixed(1) : "") : TYPES[it.type])
        + (it.kev ? R.comma + "ثبت استغلالها" : "") + R.comma + R.timeF.format(it.t) + " (" + R.ago(it.t) + ")"));
      b.onclick = function () { closePop(); act(it); };
      li.appendChild(b); ul.appendChild(li);
    });
    pop.appendChild(ul); pop.hidden = false;
    var bb = box.getBoundingClientRect();
    pop.style.left = Math.min(Math.max(x - 150, 0), Math.max(bb.width - 300, 0)) + "px";
    pop.style.top = Math.min(Math.max(y + 12, 0), Math.max(bb.width - 60, 0)) + "px";
    x0.focus({ preventScroll: true });
  }
  document.addEventListener("keydown", function (e) { if (e.key === "Escape") closePop(); });
  document.addEventListener("click", function (e) { var p = $("radar-pop"); if (!p.hidden && !p.contains(e.target) && !e.target.closest(".blip")) closePop(); });
  document.querySelectorAll("#radar-mode button").forEach(function (b) { b.onclick = function () { radarMode(b.dataset.m); }; });

  function renderRadar() {
    var bl = $("blips"); bl.textContent = "";
    var ld = $("radar-load"); if (ld) ld.remove();
    var inWin = all.filter(function (it) { var a = ageH(it); return a >= -0.5 && a <= WINDOW_H; });
    var pts = inWin.filter(RMODES[rmode]);
    var tip = $("tip"), box = $("radar");
    var placed = pts.map(function (it) {
      var ang = hash(it.id) * Math.PI * 2;
      var r = 100 * Math.sqrt(Math.min(Math.max(ageH(it), 0.05), WINDOW_H) / WINDOW_H) + (hash(it.id + "#r") - 0.5) * 9;
      r = Math.min(Math.max(r, 7), 100);
      return { it: it, x: r * Math.sin(ang), y: -r * Math.cos(ang) };
    });
    placed.sort(function (a, b) { return rank(b.it) - rank(a.it) || b.it.t - a.it.t; });
    var groups = [];
    placed.forEach(function (p) {
      var g = null;
      for (var i = 0; i < groups.length; i++) { var dx = groups[i].x - p.x, dy = groups[i].y - p.y; if (dx * dx + dy * dy < GROUP_R * GROUP_R) { g = groups[i]; break; } }
      if (g) g.m.push(p.it); else groups.push({ x: p.x, y: p.y, m: [p.it] });
    });
    groups.reverse();
    function showTip(grp, fill) {
      tip.textContent = ""; fill(tip);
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
      var show, run;
      if (g.m.length === 1) {
        var it = lead, size = !sv ? 1.7 : sv === "critical" ? 3.6 : sv === "high" ? 2.7 : 2.1;
        grp.setAttribute("aria-label", it.title);
        if (topIds[it.id]) grp.appendChild(svg("circle", { r: size, fill: col, "class": "pulse" }));
        grp.appendChild(svg("circle", { r: size, fill: col, "class": "core" }));
        if (it.kev) grp.appendChild(svg("circle", { r: size + 2, stroke: col, "class": "kev-ring" }));
        grp.appendChild(svg("circle", { r: Math.max(size + 3, 6), fill: "transparent" }));
        show = function () {
          showTip(grp, function (t) {
            var b = el("b", null, it.title); b.setAttribute("dir", "auto"); t.appendChild(b);
            t.appendChild(document.createTextNode((sv ? SEV[sv] + (it.score != null ? " " + Number(it.score).toFixed(1) : "") : TYPES[it.type])
              + (it.kev ? R.comma + "ثبت استغلالها" : "") + R.comma + R.timeF.format(it.t) + " (" + R.ago(it.t) + ")"));
          });
        };
        run = function () { hide(); act(it); };
      } else {
        var n = g.m.length, rr = Math.min(4.6 + Math.sqrt(n) * 1.2, 9);
        grp.setAttribute("aria-label", R.count(n, "عنصر واحد", "عنصران", "عناصر", "عنصراً") + " متقاربة");
        grp.appendChild(svg("circle", { r: rr, fill: col, "class": "grp-bg" }));
        grp.appendChild(svg("circle", { r: rr, stroke: col, "class": "grp-ring" }));
        if (kev) grp.appendChild(svg("circle", { r: rr + 2, stroke: "#FF6B66", "class": "kev-ring" }));
        var tx = svg("text", { "class": "grp-n", y: "0.35" }); tx.textContent = n > 99 ? "99+" : String(n); grp.appendChild(tx);
        show = function () {
          var crit = g.m.filter(function (it) { return sevOf(it) === "critical"; }).length, k = g.m.filter(function (it) { return it.kev; }).length;
          showTip(grp, function (t) {
            t.appendChild(el("b", null, R.count(n, "عنصر واحد", "عنصران", "عناصر", "عنصراً") + " متقاربة"));
            t.appendChild(document.createTextNode((crit ? "منها " + nf.format(crit) + " حرجة" + R.comma : "") + (k ? nf.format(k) + " ثبت استغلالها" + R.comma : "") + "اضغط لعرضها"));
          });
        };
        run = function () { hide(); var bb = box.getBoundingClientRect(), pb = grp.getBoundingClientRect(); openPop(g.m, pb.left - bb.left + pb.width / 2, pb.top - bb.top + pb.height / 2); };
      }
      grp.addEventListener("mouseenter", show); grp.addEventListener("mouseleave", hide);
      grp.addEventListener("focus", show); grp.addEventListener("blur", hide);
      grp.addEventListener("click", function (e) { e.stopPropagation(); run(); });
      grp.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); run(); } });
      bl.appendChild(grp);
    });
    var crit = inWin.filter(function (it) { return sevOf(it) === "critical"; }).length;
    var head = nf.format(inWin.length) + " عنصراً في آخر 24 ساعة من اللقطة" + (crit ? "، منها " + nf.format(crit) + " حرجة" : "");
    var shownTxt = pts.length === inWin.length ? "" : ". يظهر منها " + nf.format(pts.length) + (rmode === "key" ? " (الحرجة والعالية والمستغلة)" : " (الثغرات)");
    $("radar-count").textContent = head + shownTxt + (groups.length < pts.length ? "، مرسومة في " + nf.format(groups.length) + " علامة" : "");
    $("radar-cap").textContent = "خريطة رادار لآخر 24 ساعة من اللقطة، الأحدث في المركز: " + head + ". العناصر المتداخلة مجمّعة وعددها داخلها، واضغط المجموعة لعرضها.";
  }

  // ---------- updates and news (the same "why it matters" rules as «رادار اليوم» on the main site)
  var DEALS = /(deals?|sale|discount|% off|black friday|cyber monday|prime day|coupon|gift guide|best .{0,30} to buy)/i;
  function tcard(box, label, color, it, title, why, href) {
    var c = el("article", "t-card"); c.style.setProperty("--c", color);
    var top = el("div", "t-top"); top.appendChild(el("span", "t-kind", label));
    var tm = el("time", null, R.fmtDate(it.date) || R.dateF.format(it.t)); tm.dateTime = new Date(it.t).toISOString(); top.appendChild(tm);
    c.appendChild(top);
    var h = el("h3"), a = el("a", null, title); a.setAttribute("dir", "auto"); if (R.safeUrl(href)) R.link(a, R.safeUrl(href));
    h.appendChild(a); c.appendChild(h);
    var w = el("p", "t-why"); w.appendChild(el("b", null, why[0])); w.appendChild(document.createTextNode(why[1])); c.appendChild(w);
    c.appendChild(el("p", "t-src", "المصدر: " + R.srcName(it.source)));
    box.appendChild(c);
  }
  function renderNews() {
    var ub = $("updates"); ub.textContent = "";
    all.filter(function (it) { return it.type === "upd" && it.utype !== "release" && ageH(it) <= 72; })
      .sort(function (a, b) { return (b.action - a.action) || ((b.cveN || 0) - (a.cveN || 0)) || b.t - a.t; }).slice(0, 3).forEach(function (u) {
        var uw = (u.cveN ? "يصلح " + R.count(u.cveN, "ثغرة واحدة", "ثغرتين", "ثغرات", "ثغرة") : "نشرة أمنية من الشركة") + " في " + (u.product || u.system)
          + (u.action ? "، منها ثغرة ثبت استغلالها" : "") + (u.fixed ? "، والإصدار المصحح " + u.fixed : "") + ".";
        tcard(ub, "تحديث أمني", u.action ? "var(--s-critical)" : "var(--s-low)", u, u.title, ["لماذا يهمك: ", uw], u.link);
      });
    var nb = $("news"); nb.textContent = "";
    var pool = all.filter(function (it) { return it.type !== "vul" && it.type !== "upd" && it.sumSrc === "llm" && it.summary && ageH(it) <= 48 && !DEALS.test(it.title); })
      .sort(function (a, b) { return b.t - a.t; });
    var sec = pool.filter(function (it) { return it.type === "sec"; }).slice(0, 3), tech = pool.filter(function (it) { return it.type !== "sec"; }).slice(0, 6 - sec.length);
    sec.concat(tech).forEach(function (n) {
      tcard(nb, n.type === "sec" ? "خبر أمني" : "خبر تقني", n.type === "sec" ? "var(--s-high)" : "var(--s-news)", n, n.title, ["الخلاصة: ", n.summary], n.link);
    });
  }

  // ---------- how it works: the real pipeline steps, then one real vulnerability followed through them
  function renderHow() {
    var vul = all.filter(function (it) { return it.type === "vul"; });
    var srcs = {}; all.forEach(function (it) { srcs[R.srcName(it.source)] = 1; });
    var llm = all.filter(function (it) { return it.sumSrc === "llm"; }).length;
    var steps = [
      ["يجمع", "من المصادر الرسمية: قاعدة الثغرات الأمريكية، وقائمة الثغرات المستغلة فعلياً، ونشرات الشركات الرسمية، ومواقع الأخبار التقنية. في هذه اللقطة " + nf.format(all.length) + " عنصراً من " + nf.format(Object.keys(srcs).length) + " مصدراً."],
      ["يلخّص بالعربي", "نموذج ذكاء اصطناعي يعمل على الجهاز نفسه يكتب ملخصاً عربياً قصيراً، ثم يمر بفحص جودة، وإذا رسب الملخص لا يُنشر. في اللقطة " + nf.format(llm) + " ملخصاً آلياً."],
      ["يحسب الخطر", "درجة من 100 لأولوية التصرف: الخطورة التقنية CVSS (35)، والاستغلال الفعلي (50)، والانتشار (10)، وتوفر الإصلاح (5)."],
      ["يحدد الحالة", "هل ثبت استغلالها؟ وهل صدر لها إصلاح؟ من قائمة CISA ووسوم NVD ونشرات الشركات، وما لا نعرفه نقول عنه «غير معروف» ولا نخمّن."],
      ["ينشر وينبّه", "يحدّث الموقع تلقائياً كل ساعة، وينشر خبراً يومياً في X، ويرسل للمشرف إشعاراً على تيليقرام."]
    ];
    var ol = $("steps"); ol.textContent = "";
    steps.forEach(function (s, i) {
      var li = el("li"); li.appendChild(el("span", "dm-step-n num", nf.format(i + 1)));
      var b = el("div"); b.appendChild(el("b", null, s[0])); b.appendChild(el("p", null, s[1])); li.appendChild(b); ol.appendChild(li);
    });
    var ex = attention().filter(function (it) { return it.sumSrc === "llm" && it.summary; })[0] || attention()[0];
    var box = $("example"); box.textContent = "";
    if (!ex) { box.hidden = true; return; }
    var cv = R.splitCve(ex);
    var hd = el("div", "dm-ex-head"); hd.appendChild(el("h3", null, "مثال حي من اللقطة"));
    var idb = el("bdi", "cve", cv.id || ex.id); hd.appendChild(idb); box.appendChild(hd);
    var flow = el("ol", "dm-flow");
    function stage(label, fill) { var li = el("li"); li.appendChild(el("span", "dm-flow-l", label)); var v = el("div", "dm-flow-v"); fill(v); li.appendChild(v); flow.appendChild(li); }
    stage("وصلت من", function (v) { v.textContent = R.srcName(ex.source) + "، " + (R.fmtDate(ex.date) || R.dateF.format(ex.t)); });
    var orig = null;
    stage("النص الأصلي", function (v) { orig = el("p", "dm-orig", "…"); orig.setAttribute("dir", "ltr"); orig.setAttribute("lang", "en"); v.appendChild(orig); });
    stage("ملخص رادار", function (v) { var p = el("p", null, ex.summary || "لا يوجد ملخص عربي لهذا العنصر."); p.setAttribute("dir", "auto"); v.appendChild(p); });
    stage("الخطر", function (v) { v.appendChild(sevPill(ex)); v.appendChild(R.riskBadge(ex)); });
    stage("الحالة", function (v) { v.appendChild(R.statusPill("expl", ex, true)); v.appendChild(R.statusPill("fix", ex, true)); });
    box.appendChild(flow);
    var more = el("button", "btn dm-ex-open", "افتح تفاصيلها كاملة"); more.type = "button"; more.onclick = function () { R.openDetail(ex); };
    box.appendChild(more);
    R.loadDetails().then(function (d) {
      det = d; var t = d[ex.id] && d[ex.id].text ? d[ex.id].text.trim() : "";
      orig.textContent = t ? (t.length > 260 ? t.slice(0, 250).replace(/\s+\S*$/, "") + "…" : t) : (cv.rest || ex.title);
    }, function () { orig.textContent = cv.rest || ex.title; });
  }

  // ---------- presentation mode: PageDown / ← next section, PageUp / → previous (RTL), and the dock buttons
  var slides = [].slice.call(document.querySelectorAll(".slide"));
  function current() {
    var y = innerHeight * 0.35, idx = 0;
    slides.forEach(function (s, i) { if (s.getBoundingClientRect().top <= y) idx = i; });
    return idx;
  }
  function goSlide(i) { i = Math.max(0, Math.min(slides.length - 1, i)); go(slides[i]); }
  function paintDock() {
    var i = current();
    $("dm-pos").textContent = nf.format(i + 1) + " / " + nf.format(slides.length) + "، " + slides[i].dataset.title;
    $("dm-prev").disabled = i === 0; $("dm-next").disabled = i === slides.length - 1;
    document.querySelectorAll(".nav a").forEach(function (a) { a.setAttribute("aria-current", String(a.getAttribute("href") === "#" + slides[i].id)); });
  }
  var raf = 0;
  addEventListener("scroll", function () { if (!raf) raf = requestAnimationFrame(function () { raf = 0; paintDock(); }); }, { passive: true });
  addEventListener("resize", paintDock);
  $("dm-prev").onclick = function () { goSlide(current() - 1); };
  $("dm-next").onclick = function () { goSlide(current() + 1); };
  document.addEventListener("keydown", function (e) {
    if (e.altKey || e.ctrlKey || e.metaKey || e.defaultPrevented) return;
    var tag = (document.activeElement || {}).tagName || "";
    if (/^(INPUT|TEXTAREA|SELECT)$/.test(tag) || document.querySelector("dialog[open]") || !$("radar-pop").hidden) return;
    var d = { PageDown: 1, ArrowLeft: 1, PageUp: -1, ArrowRight: -1 }[e.key];
    if (!d) return;
    e.preventDefault(); goSlide(current() + d);
  });

  // ---------- start
  radarGrid();
  R.load().then(function (res) {
    all = res.items; all.forEach(function (it) { byId[it.id] = it; });
    renderKpis(); renderNow(); renderRadar(); renderSugg(); renderNews(); renderHow();
    $("end-note").textContent = "البيانات في هذا العرض لقطة حقيقية من رادار التقنية بتاريخ " + snapLabel() + "، ولا تتحدّث. كل رقم فيها من مصادره الرسمية.";
    paintDock();
  }).catch(function () { var ld = $("radar-load"); if (ld) ld.textContent = "لا توجد بيانات"; });
  paintDock();
})();
