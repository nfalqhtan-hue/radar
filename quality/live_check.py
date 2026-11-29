"""Checks the published site (GitHub Pages) for the features shipped on 2026-11-28/29. Read-only, a handful of requests.
Usage: python quality/live_check.py   (exit code 1 if any check fails)"""
import json, re, sys, time, urllib.request
BASE = "https://nfalqhtan-hue.github.io/radar/"

def get(path):
    req = urllib.request.Request(BASE + path + ("&" if "?" in path else "?") + "nc=" + str(time.time()), headers={"User-Agent": "radar-altaqniya/0.6 (self check)"})
    with urllib.request.urlopen(req, timeout=30) as r: return r.status, r.read()

ok = 0; bad = 0
def check(name, cond):
    global ok, bad
    print(("PASS " if cond else "FAIL ") + name); ok += bool(cond); bad += not cond

_, idx = get("index.html"); idx = idx.decode()
check("home: search band right after the nav, KPIs, attention cards list, radar modes", all(x in idx for x in ('class="qbar"', 'id="kpis"', 'id="now"', 'id="radar-mode"'))
      and idx.index('class="qbar"') < idx.index('class="hero"'))
check("home: Open Graph image tag", 'og:image' in idx)
v = re.search(r"core\.js\?v=(r\d+)", idx).group(1)
_, core = get("assets/core.js?v=" + v); core = core.decode()
check("core.js: intro once per session with skip button and reduced-motion guard", "radar-intro" in core and "r-intro-skip" in core and "R.reduced" in core)
check("core.js: page prefetch and status pills / personal marks", "prefetch" in core and "R.statusPill" in core and "R.patched" in core)
_, css = get("assets/app.css?v=" + re.search(r"app\.css\?v=(r\d+)", idx).group(1)); css = css.decode()
check("app.css: view transitions and new high/medium colours", "@view-transition" in css and "#995700" in css and "#6B6B00" in css)
_, d = get("data.json"); d = json.loads(d)
vul = [i for i in d["items"] if i["type"] == "vul"]
check("data.json: every vulnerability has expl and fix", all(i.get("expl") in ("confirmed", "poc", "none", "unknown") and i.get("fix") in ("fixed", "workaround", "no_fix", "unknown") for i in vul))
check("data.json: confirmed exploitation only for CISA KEV items", all((i["expl"] == "confirmed") == bool(i["kev"]) for i in vul))
check("data.json: source health present", isinstance(d.get("health"), dict) and set(d["health"]) >= {"kev", "nvd", "rss"})
paged = [i["id"] for i in vul if i.get("page")]
check("data.json: shareable pages flagged (critical or exploited only)", paged and all(i["kev"] or i["severity"] == "critical" for i in vul if i.get("page")))
s, vp = get("v/" + paged[0] + ".html"); vp = vp.decode()
check("vuln page: live, with OG title/description/image, Twitter card, CSP", s == 200 and all(x in vp for x in ("og:title", "og:description", "og:image", "twitter:card", "Content-Security-Policy")))
s, og = get("assets/og.png")
check("og.png: served (PNG)", s == 200 and og[:4] == b"\x89PNG")
_, al = get("alerts.html"); al = al.decode()
check("alerts: fix filter, fix column and fixed-first sort", all(x in al for x in ('id="fixes"', 'data-sort="fix"', ">الإصلاح</th>")))
_, wk = get("reports/weekly/index.json"); wk = json.loads(wk)
check("weekly report: archive index lists at least one week", len(wk.get("reports", [])) >= 1)
w0 = wk["reports"][0]["week"]; _, wr = get("reports/weekly/" + w0 + ".json"); wr = json.loads(wr)
check("weekly report: top vulns with separate statuses, period and generation time", wr["top_vulns"] and "expl" in wr["top_vulns"][0] and "fix" in wr["top_vulns"][0] and wr["period"]["start"] and wr["generated_at"])
_, st = get("stats.json"); st = json.loads(st)
check("stats.json: health for the statistics page", isinstance(st.get("health"), dict))
_, rp_ = get("report.html"); check("report page: daily/weekly switch", 'class="r-kind"' in rp_.decode())
s, lh = get("learn.html"); lh = lh.decode()
check("learn hub: live, with lessons and a searchable dictionary", s == 200 and 'id="gq"' in lh and lh.count('class="l-card"') >= 10 and 'id="t-cve"' in lh)
_, li = get("learn/index.json"); li = json.loads(li)
check("learn index: lessons and terms for search and term links", len(li["lessons"]) >= 10 and len(li["terms"]) >= 30)
s, lp = get("learn/" + li["lessons"][0]["slug"] + ".html"); lp = lp.decode()
check("lesson page: live, Open Graph tags, related-now box", s == 200 and "og:title" in lp and 'id="related"' in lp)
check("vuln page: terms link to the dictionary, Learn in the nav", "learn.html#t-" in vp and "learn.html" in vp)
check("vuln page: lessons, save and share at the end", 'class="v-learn"' in vp and "data-share" in vp and "data-save=" in vp)
check("weekly report: KEV additions, what stood out and lessons in the data", "kev_new" in wr and "stood_out" in wr and "lessons" in wr)
s, wp = get("reports/weekly/" + w0 + ".html"); wp = wp.decode()
check("weekly page: live, own canonical URL and Open Graph tags", s == 200 and ("reports/weekly/" + w0 + ".html") in wp and "og:title" in wp)
s, fx = get("feed.xml")
import xml.dom.minidom
s, fo = get("follow.html"); fo = fo.decode()
check("follow page: live, readable, with the feed link to copy (RSS buttons lead here, not to raw XML)", s == 200 and 'id="feed-url"' in fo and "feed.xml" in fo and "follow.html" in wp)
check("feed.xml: valid Atom with entries", s == 200 and len(xml.dom.minidom.parseString(fx).getElementsByTagName("entry")) >= 1)
print(f"\n{ok} passed, {bad} failed")
sys.exit(1 if bad else 0)
