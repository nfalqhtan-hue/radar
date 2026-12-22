/* Tech Radar: Follow page. Copy the feed link, and show the newest entries of feed.xml so visitors see what they will get. */
(function () {
  "use strict";
  var R = window.Radar, $ = R.$, el = R.el, L = R.L;

  var inp = $("feed-url"), btn = $("copy-feed");
  inp.addEventListener("focus", function () { inp.select(); });
  btn.addEventListener("click", function () {
    var orig = btn.textContent;
    (navigator.clipboard ? navigator.clipboard.writeText(inp.value) : Promise.reject()).then(function () { btn.textContent = L("نُسخ", "Copied"); },
      function () { inp.focus(); inp.select(); btn.textContent = L("اضغط Ctrl+C", "Press Ctrl+C"); });
    setTimeout(function () { btn.textContent = orig; }, 2500);
  });

  var state = $("f-state"), ol = $("f-items");
  fetch("feed.xml", { cache: "no-cache" }).then(function (r) { if (!r.ok) throw new Error("HTTP " + r.status); return r.text(); }).then(function (t) {
    var doc = new DOMParser().parseFromString(t, "application/xml");
    if (doc.getElementsByTagName("parsererror").length) throw new Error("bad-format");
    var es = [].slice.call(doc.getElementsByTagName("entry"), 0, 8);
    ol.textContent = "";
    if (!es.length) { state.textContent = L("الخلاصة فاضية الآن.", "The feed is empty right now."); return; }
    state.textContent = L("أحدث 8 عناصر:", "The newest 8 items:");
    es.forEach(function (e) {
      var get = function (n) { var x = e.getElementsByTagName(n)[0]; return x ? x.textContent : ""; };
      var lk = e.getElementsByTagName("link")[0], href = lk ? lk.getAttribute("href") : "", u = R.safeUrl(href);
      var li = el("li"), a = el(u ? "a" : "span", null, get("title")); a.dir = R.dirOf(a.textContent);
      if (u) { var x = new URL(u); a.href = x.origin === location.origin ? x.pathname + x.search : u; }
      li.appendChild(a);
      var d = get("updated"); if (d) { var tm = el("time", null, R.fmtDate(d)); tm.dateTime = d; li.appendChild(tm); }
      var s = get("summary"); if (s && !R.en) { var p = el("p", null, s.slice(0, 220)); p.dir = R.dirOf(p.textContent); li.appendChild(p); }
      ol.appendChild(li);
    });
  }).catch(function (e) { R.errorNotice(state, e, function () { location.reload(); }); });
})();
