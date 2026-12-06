"""Builds Radar Learn from learn_content.py: site/learn.html (hub + searchable glossary), site/learn/<slug>.html (one page per
lesson, with Open Graph tags) and site/learn/index.json (for search and term links). Run after editing the content:
    python quality/build_learn.py
The pages are static; only the "related now" list on each lesson is filled in the browser from the live data."""
import os, sys, json, html
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import learn_content as LC

SITE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "site")
URL = "https://nfalqhtan-hue.github.io/radar/"
V = "r33"
e = lambda s: html.escape(str(s or ""), quote=True)
CSP = ("default-src 'self'; script-src 'self' 'sha256-LLm5XCccwQJVd/6axRIc9eVFKHLYmMjx4m9vl7w5tl8='; style-src 'self' 'unsafe-inline'"
       "; font-src 'self'; img-src 'self' data: https://mr7con.goatcounter.com; connect-src 'self'; base-uri 'none'; form-action 'none'")
HEAD_JS = ('try{var d=document.documentElement,t=localStorage.getItem("radar-theme");if(t==="dark"||t==="light")d.dataset.theme=t;'
           'var l=new URLSearchParams(location.search).get("lang")||localStorage.getItem("radar-lang");if(l==="en"){d.lang="en";d.dir="ltr"}}catch(e){}')
PRIMARY = [("index.html", "الرئيسية", "Home"), ("alerts.html", "الثغرات", "Vulnerabilities"), ("news.html", "الأخبار", "News"),
           ("updates.html", "التحديثات الأمنية", "Security updates"), ("learn.html", "تعلّم", "Learn"), ("report.html#week=latest", "التقرير الأسبوعي", "Weekly report")]
MORE = [("dashboard.html", "الإحصائيات", "Statistics"), ("trends.html", "الاتجاهات", "Trends"), ("map.html", "خريطة التهديدات", "Threat map"),
        ("report.html#day=latest", "التقارير اليومية", "Daily reports"), ("about.html", "عن المشروع", "About")]
CAT = {k: (ar, en) for k, ar, en in LC.CATS}
BY = {l["slug"]: l for l in LC.LESSONS}

def nav(p):
    a = "".join(f'<a href="{p}{h}"{" aria-current=\"page\"" if h == "learn.html" else ""} data-en="{en}">{ar}</a>' for h, ar, en in PRIMARY)
    m = "".join(f'<a href="{p}{h}" data-en="{en}">{ar}</a>' for h, ar, en in MORE)
    return f'<nav class="nav" aria-label="أقسام الموقع" data-en-aria-label="Site sections">{a}<details class="nav-more"><summary data-en="More">المزيد</summary><div class="nav-more-menu">{m}</div></details></nav>'

def page(p, title, title_en, desc, url, body, extra_head=""):
    return f'''<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title data-en="{e(title_en)} | Tech Radar">{e(title)} | رادار التقنية</title>
<meta name="description" content="{e(desc)}">
<meta name="theme-color" content="#0A1428">
<meta name="referrer" content="strict-origin-when-cross-origin">
<meta http-equiv="Content-Security-Policy" content="{CSP}">
<link rel="canonical" href="{e(url)}">
<meta property="og:type" content="article">
<meta property="og:site_name" content="رادار التقنية">
<meta property="og:locale" content="ar_SA">
<meta property="og:title" content="{e(title)}">
<meta property="og:description" content="{e(desc)}">
<meta property="og:url" content="{e(url)}">
<meta property="og:image" content="{URL}assets/og.png">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:site" content="@AB1PPI">
<meta name="twitter:title" content="{e(title)}">
<meta name="twitter:description" content="{e(desc)}">
<meta name="twitter:image" content="{URL}assets/og.png">
<link rel="icon" href="{p}assets/favicon.svg">
<link rel="alternate" type="application/atom+xml" title="رادار التقنية" href="{p}feed.xml">
<script>{HEAD_JS}</script>
<link rel="stylesheet" href="{p}assets/app.css?v={V}">
<link rel="stylesheet" href="{p}assets/learn.css?v={V}">
<script defer src="{p}assets/core.js?v={V}"></script>
<script defer src="{p}assets/learn.js?v={V}"></script>{extra_head}
</head>
<body>
<a class="skip" href="#main" data-en="Skip to content">انتقل إلى المحتوى</a>
<header class="scope">
  <div class="wrap">
    <div class="topbar">
      <a class="brand" href="{p}index.html" aria-label="رادار التقنية، الصفحة الرئيسية" data-en-aria-label="Tech Radar, home">
        <svg viewBox="0 0 32 32" aria-hidden="true"><circle cx="16" cy="16" r="15" fill="none" stroke="#2A4170"/><circle cx="16" cy="16" r="9" fill="none" stroke="#2A4170"/><path d="M16 16 L16 1 A15 15 0 0 1 29 8.5 Z" fill="#C9A063" opacity=".5"/><circle cx="22" cy="9" r="2.2" fill="#FF6B66"/></svg>
        <b data-en="Tech Radar">رادار التقنية</b>
      </a>
      {nav(p)}
      <div class="top-actions">
        <button class="icon-btn lang-btn" id="lang" type="button" lang="en" aria-label="Switch to English">EN</button>
        <button class="icon-btn" id="theme" type="button" aria-label="تبديل الوضع الليلي والفاتح" data-en-aria-label="Toggle dark and light mode"><svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true"><path d="M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5Z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/></svg></button>
      </div>
    </div>
{body}
<div class="wrap"><footer class="foot">
  <p data-en="Educational and defensive content. Lessons are in Arabic.">محتوى تعليمي ودفاعي. الدروس بالعربية.</p>
  <p data-en="A graduation project by Abdullah Talal Alqahtani and Abdullah Yaqoub Alkhalifa.">مشروع تخرج من إعداد عبدالله طلال القحطاني وعبدالله يعقوب الخليفة.</p>
</footer></div>
</body>
</html>
'''

def term_li(k, p, cur=None):
    name, simple, tech, lesson = LC.GLOSSARY[k]
    link = f' <a href="{p}learn/{lesson}.html" data-en="Lesson">الدرس</a>' if lesson and lesson != cur else ""
    return f'<li><b>{e(name)}</b>: {e(simple)}{link}</li>'

def lesson_page(l):
    p = "../"
    sec = "".join(f'<section class="l-sec" lang="ar" dir="rtl"><h2>{e(h)}</h2>' + "".join(f"<p>{e(x)}</p>" for x in ps) + "</section>" for h, ps in l["body"])
    ex = f'<aside class="l-example" lang="ar" dir="rtl"><h2>{e(l["example"][0])}</h2><p>{e(l["example"][1])}</p></aside>'
    terms = "".join(term_li(k, p, l["slug"]) for k in l["terms"] if k in LC.GLOSSARY)
    refs = "".join(f'<li><a href="{e(u)}" target="_blank" rel="noopener noreferrer">{e(t)}</a> <small dir="ltr">{e(u.split("//")[1].split("/")[0])}</small></li>' for t, u in l["refs"])
    nxt = "".join(f'<li lang="ar" dir="rtl"><a class="l-next" href="{e(s)}.html"><span>{e(CAT[BY[s]["cat"]][0])}</span><b>{e(BY[s]["title"])}</b></a></li>' for s in l["next"] if s in BY)
    body = f'''    <div class="page-head l-head">
      <p class="l-kicker"><a href="../learn.html#c-{l["cat"]}" data-en="{e(CAT[l["cat"]][1])}">{e(CAT[l["cat"]][0])}</a></p>
      <h1 data-en="{e(l["title_en"])}">{e(l["title"])}</h1>
      <p class="l-en" lang="en" dir="ltr">{e(l["title_en"])}</p>
    </div>
  </div>
</header>
<main id="main" class="wrap l-page" tabindex="-1" data-lesson="{e(l["slug"])}">
  <p class="l-only-ar" data-en="This lesson is written in Arabic." hidden></p>
  <div class="l-goal"><b data-en="You will learn">ستتعلم</b><p lang="ar" dir="rtl">{e(l["goal"])}</p></div>
  {sec}
  {ex}
  <section class="l-sec"><h2 data-en="Terms">مصطلحات</h2><ul class="l-terms" lang="ar" dir="rtl">{terms}</ul></section>
  <section class="l-sec" id="related" data-match="{e(l["match"])}"><h2 data-en="Related now on the radar">مرتبط الآن في الرادار</h2><p class="l-rel-state" data-en="Loading…">جارٍ التحميل…</p><ul class="l-rel"></ul></section>
  <section class="l-sec"><h2 data-en="References">مراجع</h2><ul class="l-refs">{refs}</ul></section>
  <section class="l-sec"><h2 data-en="Next lessons">الدرس التالي</h2><ul class="l-nexts">{nxt}</ul></section>
  <p class="l-back"><a class="btn" href="../learn.html" data-en="All lessons and the dictionary">كل الدروس والقاموس</a></p>
</main>'''
    return page(p, l["title"], l["title_en"], l["goal"], f"{URL}learn/{l['slug']}.html", body)

# the title font comes in two files (letters, spaces). Without both loaded early, the first title went to one line and back to two, and the page jumped
HUB_FONTS = '\n<link rel="preload" href="assets/fonts/kufi-500-800-latin.woff2" as="font" type="font/woff2" crossorigin>\n<link rel="preload" href="assets/fonts/kufi-500-800-arabic.woff2" as="font" type="font/woff2" crossorigin fetchpriority="low">'
def hub():
    cats = ""
    for k, ar, en in LC.CATS:
        ls = [l for l in LC.LESSONS if l["cat"] == k]
        if not ls: continue
        cards = "".join(f'<li lang="ar" dir="rtl"><a class="l-card" href="learn/{l["slug"]}.html"><b>{e(l["title"])}</b><span>{e(l["goal"])}</span></a></li>' for l in ls)
        cats += f'<section class="h-cat" id="c-{k}"><h2 data-en="{e(en)}">{e(ar)}</h2><ul class="h-cards">{cards}</ul></section>'
    gl = ""
    for k, (name, simple, tech, lesson) in sorted(LC.GLOSSARY.items(), key=lambda x: x[1][0]):
        link = f'<a href="learn/{lesson}.html" data-en="Read the lesson">اقرأ الدرس</a>' if lesson else ""
        gl += (f'<li class="g-item" id="t-{k}" data-q="{e((name + " " + simple + " " + tech + " " + k).lower())}"><details><summary><b>{e(name)}</b>'
               f'<span>{e(simple)}</span></summary><p class="g-tech"><span data-en="Technical">تقنياً</span>: {e(tech)}</p>{link}</details></li>')
    body = f'''    <div class="page-head">
      <h1 data-en="Learn with Radar">تعلّم مع رادار</h1>
      <p data-en="Short lessons in Arabic for beginners and the curious, each linked to what is happening on the radar now, plus a dictionary of the terms you meet in the news.">دروس قصيرة بالعربية للمبتدئ والمهتم، كل درس مربوط بما يحدث في الرادار الآن، وقاموس للمصطلحات التي تقابلها في الأخبار.</p>
    </div>
  </div>
</header>
<main id="main" class="wrap h-page" tabindex="-1">
  <p class="l-only-ar" data-en="Lessons are written in Arabic." hidden></p>
  {cats}
  <section class="h-dict" id="dictionary" aria-labelledby="dict-h">
    <h2 id="dict-h" data-en="Dictionary">القاموس</h2>
    <div class="g-search"><label class="sr" for="gq" data-en="Search the dictionary">ابحث في القاموس</label>
      <input id="gq" type="search" placeholder="ابحث عن مصطلح: CVE، ثغرة صفرية، XSS…" data-en-placeholder="Search a term: CVE, zero-day, XSS…" autocomplete="off" maxlength="60"></div>
    <p class="g-count" id="gcount" aria-live="polite"></p>
    <ul class="g-list" id="glist" lang="ar" dir="rtl">{gl}</ul>
  </section>
</main>'''
    return page("", "تعلّم مع رادار", "Learn with Radar", "دروس قصيرة بالعربية في الأمن السيبراني والتقنية، وقاموس للمصطلحات.", f"{URL}learn.html", body, HUB_FONTS)

def main():
    os.makedirs(os.path.join(SITE, "learn"), exist_ok=True)
    for l in LC.LESSONS:
        for s in l["next"]: assert s in BY, (l["slug"], s)
        for t in l["terms"]: assert t in LC.GLOSSARY, (l["slug"], t)
        open(os.path.join(SITE, "learn", l["slug"] + ".html"), "w", encoding="utf-8").write(lesson_page(l))
    open(os.path.join(SITE, "learn.html"), "w", encoding="utf-8").write(hub())
    idx = dict(lessons=[dict(slug=l["slug"], title=l["title"], title_en=l["title_en"], cat=l["cat"], goal=l["goal"]) for l in LC.LESSONS],
               terms=[dict(key=k, name=v[0], simple=v[1], tech=v[2], lesson=v[3]) for k, v in LC.GLOSSARY.items()])
    json.dump(idx, open(os.path.join(SITE, "learn", "index.json"), "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
    print(f"built {len(LC.LESSONS)} lessons, {len(LC.GLOSSARY)} terms")

if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
