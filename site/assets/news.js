/* Tech Radar: news page. Technology and security news from data.json, filtered by type and search, newest first.
   Each item shows what its source published (Arabic summary, machine-written) and links to the original story. */
(function () {
  "use strict";
  var R = window.Radar, $ = R.$, el = R.el, nf = R.nf, L = R.L;
  var PAGE = 30;
  var NEWS = ["sec", "ai", "gen", "os", "dev", "fix"];
  var LABEL = { "": L("الكل", "All"), sec: L("أمن سيبراني", "Cybersecurity"), ai: L("ذكاء اصطناعي", "AI"), gen: L("شركات وتقنية", "Tech & companies"),
    os: L("أنظمة التشغيل", "Operating systems"), dev: L("أجهزة وجوالات", "Devices"), fix: L("مشكلات محلولة", "Fixed issues") };
  var all = [], st = { type: "", q: "", shown: PAGE };

  function readHash() {
    var p = R.hashParams();
    st.type = NEWS.indexOf(p.get("type")) >= 0 ? p.get("type") : "";
    st.q = (p.get("q") || "").replace(/[\u0000-\u001f<>]/g, "").slice(0, 80); $("nq").value = st.q;
  }
  function writeHash() { var p = new URLSearchParams(); if (st.type) p.set("type", st.type); if (st.q) p.set("q", st.q); R.setHash(p); }
  function hay(it) { return it._h || (it._h = R.norm([it.title, it.summary, R.srcName(it.source), it.source].join(" "))); }
  function match(it, skipType) {
    if (!skipType && st.type && it.type !== st.type) return false;
    if (st.q) { var h = hay(it), ts = R.norm(st.q).split(/\s+/).filter(Boolean); for (var i = 0; i < ts.length; i++) if (h.indexOf(ts[i]) < 0) return false; }
    return true;
  }
  function chips() {
    var box = $("ntypes"); box.textContent = "";
    var base = all.filter(function (it) { return match(it, true); });
    [""].concat(NEWS).forEach(function (t) {
      var n = t ? base.filter(function (it) { return it.type === t; }).length : base.length;
      if (t && !n && st.type !== t) return;
      var b = el("button", "filter"); b.type = "button"; b.setAttribute("aria-pressed", String(st.type === t));
      b.appendChild(el("span", null, LABEL[t])); b.appendChild(el("span", "n", nf.format(n)));
      b.onclick = function () { st.type = t; update(); };
      box.appendChild(b);
    });
  }
  function card(it) {
    var a = el("article", "n-card"); a.style.setProperty("--c", it.type === "sec" ? "var(--s-high)" : "var(--s-news)");
    var top = el("div", "n-top");
    top.appendChild(el("span", "tag", LABEL[it.type] || ""));
    top.appendChild(el("bdi", "n-src", R.srcName(it.source)));
    var tm = el("time", null, R.dayLabel(it.t) + L("، ", ", ") + R.timeF.format(it.t)); tm.dateTime = new Date(it.t).toISOString(); top.appendChild(tm);
    top.appendChild(R.saveBtn(it));
    a.appendChild(top);
    var url = R.safeUrl(it.link), h = el("h2");
    var ta = el(url ? "a" : "span", null, it.title); ta.setAttribute("dir", "auto"); if (url) R.link(ta, url);
    h.appendChild(ta); a.appendChild(h);
    if (!R.en && it.summary && it.sumSrc === "llm") {
      var p = el("p", "n-sum"); var tg = el("span", "src-tag", "ملخص آلي"); tg.title = "كتبه نموذج لغوي واجتاز فحص الجودة، وقد يخطئ"; p.appendChild(tg);
      p.appendChild(document.createTextNode(it.summary)); a.appendChild(p);
    }
    if (url) {
      var f = el("div", "n-foot");
      f.appendChild(R.link(el("a", null, L("اقرأ الخبر من مصدره", "Read it at the source")), url));
      if (it.linkBad) f.appendChild(el("span", "link-bad", L("الرابط الأصلي لا يعمل حالياً", "The original link is not working now")));
      a.appendChild(f);
    }
    return a;
  }
  function render() {
    var list = all.filter(function (it) { return match(it); });
    var feed = $("nfeed"); feed.textContent = ""; feed.setAttribute("aria-busy", "false");
    $("nresult").textContent = (st.type || st.q) ? L("النتائج: ", "Results: ") + nf.format(list.length) + L(" من ", " of ") + nf.format(all.length) : "";
    if (!list.length) {
      var e = el("div", "empty");
      e.appendChild(el("b", null, st.q ? L("لا أخبار تطابق «", "No news matches “") + st.q + L("». ", "”. ") : L("لا أخبار في هذا القسم الآن. ", "No news in this section right now. ")));
      e.appendChild(document.createTextNode(L("جرّب كلمة أعم، أو ابحث في الرئيسية لتشمل الثغرات والتحديثات.", "Try a broader word, or search from the home page to include vulnerabilities and updates.")));
      var b = el("button", "btn", L("إلغاء البحث والتصفية", "Clear search and filters")); b.type = "button";
      b.onclick = function () { st.type = ""; st.q = ""; $("nq").value = ""; update(); }; e.appendChild(b);
      feed.appendChild(e);
    }
    var lastDay = null, frag = document.createDocumentFragment();
    list.slice(0, st.shown).forEach(function (it) {
      var d = R.dayLabel(it.t); if (d !== lastDay) { frag.appendChild(el("h3", "day", d)); lastDay = d; }
      frag.appendChild(card(it));
    });
    feed.appendChild(frag);
    var more = $("nmore"), rest = list.length - st.shown;
    more.hidden = rest <= 0; more.textContent = L("عرض المزيد (", "Show more (") + nf.format(rest) + L(" متبقية)", " left)");
  }
  function update(keep) { if (!keep) st.shown = PAGE; chips(); render(); writeHash(); }

  var deb;
  $("nq").addEventListener("input", function (e) { clearTimeout(deb); deb = setTimeout(function () { st.q = e.target.value.trim().slice(0, 80); update(); }, 160); });
  $("nq").addEventListener("keydown", function (e) { if (e.key === "Escape" && this.value) { this.value = ""; st.q = ""; update(); } });
  $("nmore").onclick = function () { st.shown += PAGE; update(true); };
  document.addEventListener("radar-marks", function () { if (all.length) render(); });

  R.load().then(function (d) {
    all = d.items.filter(function (it) { return NEWS.indexOf(it.type) >= 0; }).sort(function (a, b) { return b.t - a.t; });
    readHash(); update(true);
  }).catch(function (err) { $("ntypes").textContent = ""; R.errorNotice($("nfeed"), err, function () { location.reload(); }); });
})();
