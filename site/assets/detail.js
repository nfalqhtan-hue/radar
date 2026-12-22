/* Tech Radar: the vulnerability details window and the print report. Loaded by core.js on first use (R.needDetail). */
(function () {
  "use strict";
  var R = window.Radar, L = R.L;
  R.ADVICE = L("حدّث النظام أو البرنامج المتأثر إلى أحدث إصدار من المصدر الرسمي، وراجع نشرة الشركة لتفاصيل الإصلاح.",
    "Update the affected system or software to the latest version from the official source, and check the vendor advisory for fix details.");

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
    var top = R.el("section", "d-top"), ht = R.el("p", "d-h", R.titleOf(it)); ht.setAttribute("dir", R.dirOf(ht.textContent)); top.appendChild(ht);
    var tags = R.el("div", "d-tags");
    var sevP = tags.appendChild(R.el("span", "pill", L("الخطورة: ", "Severity: ") + R.SEV[sv])); sevP.dataset.sev = sv;
    tags.appendChild(R.statusPill("expl", it, true));
    tags.appendChild(R.statusPill("fix", it, true));
    head.appendChild(tags); head.appendChild(close);
    box.appendChild(head);
    var sumTxt = R.sumOf(it);
    if (sumTxt) { var sp = R.el("p", "d-sum", sumTxt); sp.setAttribute("dir", "rtl"); sp.setAttribute("lang", "ar"); top.appendChild(sp); }
    box.appendChild(top);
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

    if (it.type === "vul") {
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
    R.applyLevel(box); R.recent.add(it.id, (cv.id ? cv.id + " " : "") + R.titleOf(it));
    close.focus({ preventScroll: true }); d.scrollTop = 0;
    animateDetail(d, box);

    R.loadDetail(it.id).then(function (x) {
      if (dlgItem !== it) return;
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
        if (!R.en && x.title_ar) li.appendChild(R.el("span", "d-rt", String(x.title_ar)));
        if (typeof x.score === "number") li.appendChild(R.el("small", null, " CVSS " + x.score.toFixed(1) + (x.kev ? L("، ثبت استغلالها", ", exploited") : "")));
      } else {
        var u = R.safeUrl(x.link), b = R.el(u ? "a" : "span", null, String((!R.en && x.title_ar) || x.title || "")); if (u) R.link(b, u); b.setAttribute("dir", R.dirOf(b.textContent)); li.appendChild(b);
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
      var t = R.el("span", "t", R.titleOf(it)); t.setAttribute("dir", R.dirOf(t.textContent)); c.appendChild(t);
      if (R.sumOf(it)) c.appendChild(R.el("span", "s", R.sumOf(it)));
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
    rep.appendChild(R.el("p", "pr-note", L("درجات CVSS منقولة من قاعدة NVD الأمريكية، وحالة الاستغلال من قائمة وكالة CISA. الخطورة والاستغلال أمران منفصلان. درجة الخطر (من 100) أولوية تصرف يحسبها الرادار بمعادلة منشورة في صفحة «عن المشروع». ملخصات الثغرات والتحديثات مكتوبة من بيانات السجلات نفسها، وملخصات الأخبار مكتوبة بالذكاء الاصطناعي وقد تخطئ، والمرجع هو رابط المصدر.",
      "CVSS scores come from the US NVD database and exploitation status from CISA's list; severity and exploitation are separate facts. The risk score (out of 100) is a priority computed by the radar with a formula published on the About page. Vulnerability and update summaries are written from the records themselves; news summaries are written with AI and can be wrong. The source link is the reference.")));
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
})();
