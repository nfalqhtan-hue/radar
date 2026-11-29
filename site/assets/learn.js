/* Tech Radar: Radar Learn. Hub: dictionary search. Lesson pages: "related now" from the live data (news and vulnerabilities
   whose title or summary match the lesson's topic), newest first. Lessons themselves are static. */
(function () {
  "use strict";
  var R = window.Radar, $ = R.$, el = R.el, L = R.L;
  if (R.en) document.querySelectorAll(".l-only-ar").forEach(function (p) { p.hidden = false; });

  // ---------- dictionary search (hub)
  var gq = $("gq");
  if (gq) {
    var items = [].slice.call(document.querySelectorAll(".g-item"));
    var count = function () { var n = items.filter(function (i) { return !i.hidden; }).length; $("gcount").textContent = gq.value ? (R.en ? n + " terms" : R.count(n, "مصطلح واحد", "مصطلحان", "مصطلحات", "مصطلحاً")) : ""; };
    gq.addEventListener("input", function () {
      var q = R.norm(gq.value.trim());
      items.forEach(function (i) { i.hidden = !!q && R.norm(i.dataset.q).indexOf(q) < 0; });
      count();
    });
    // a link to #t-key opens that term
    function openHash() { var t = location.hash.slice(1); if (/^t-[a-z0-9-]+$/.test(t) && $(t)) { var d = $(t).querySelector("details"); d.open = true; $(t).scrollIntoView({ block: "center" }); } }
    window.addEventListener("hashchange", openHash); openHash();
  }

  // ---------- related now (lesson pages)
  var rel = $("related");
  if (rel) {
    var re; try { re = new RegExp(rel.dataset.match, "i"); } catch (e) { re = null; }
    var state = rel.querySelector(".l-rel-state"), ul = rel.querySelector(".l-rel");
    fetch("../data.json", { cache: "no-cache" }).then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); }).then(function (d) {
      // unscored vulnerabilities are left out here, as on the home page's focused view
      var list = (d.items || []).filter(function (it) { return re && it && !(it.type === "vul" && it.score == null) && (re.test(it.title || "") || re.test(it.summary || "")); })
        .sort(function (a, b) { return (Date.parse(b.date) || 0) - (Date.parse(a.date) || 0); }).slice(0, 6);
      ul.textContent = "";
      if (!list.length) { state.textContent = L("لا يوجد في بيانات الرادار الآن ما يرتبط بهذا الدرس.", "Nothing on the radar right now relates to this lesson."); return; }
      state.textContent = L("أحدث ما في الرادار عن هذا الموضوع:", "The latest on the radar about this topic:");
      list.forEach(function (it) {
        var li = el("li"), kind = it.type === "vul" ? L("ثغرة", "Vulnerability") : it.type === "upd" ? L("تحديث أمني", "Security update") : L("خبر", "News");
        li.appendChild(el("span", "d-rk", kind));
        var vul = it.type === "vul", txt = vul ? it.id + (it.system ? L(" في ", " in ") + it.system : "") : it.title;
        var a = el("a", null, txt); a.setAttribute("dir", "auto");
        if (vul) a.href = it.page ? "../v/" + encodeURIComponent(it.id) + ".html" : "../index.html#v=" + encodeURIComponent(it.id);
        else { var u = R.safeUrl(it.link); if (u) R.link(a, u); }
        if (vul && it.summary && !R.en) a.title = it.summary;
        li.appendChild(a); ul.appendChild(li);
      });
    }).catch(function () { state.textContent = L("تعذّر تحميل بيانات الرادار الآن.", "Could not load the radar's data right now."); });
  }
})();
