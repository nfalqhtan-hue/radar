"""Crawls the site served locally (python -m http.server in site/) and reports broken internal links and assets.
Also lists the external links found on the hand-written pages (not news / vulnerability links, which the pipeline's
daily link check covers) so they can be checked too.
Usage: python quality/crawl_check.py [base_url]   (default http://127.0.0.1:8771/)"""
import sys, re, urllib.request, urllib.parse, html.parser, json
sys.stdout.reconfigure(encoding="utf-8")
BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8771/"

class P(html.parser.HTMLParser):
    def __init__(self): super().__init__(); self.refs = []; self.ids = []
    def handle_starttag(self, tag, a):
        a = dict(a)
        for k in ("href", "src"):
            if a.get(k) and not (tag == "link" and a.get("rel") in ("preconnect",)): self.refs.append((tag, a[k]))
        if a.get("id"): self.ids.append(a["id"])

def get(u):
    try:
        with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "radar-crawl"}), timeout=20) as r: return r.status, r.read()
    except urllib.error.HTTPError as e: return e.code, b""
    except Exception as e: return str(e), b""

seen, queue, broken, external, dup_ids, pages = set(), [BASE + "index.html"], [], {}, [], 0
for p in ("learn.html", "follow.html", "about.html", "report.html", "feed.xml", "reports/weekly/index.json", "reports/index.json"):
    queue.append(BASE + p)
import glob, os   # every generated page too (vulnerability pages and weekly pages are reached by script, not plain links)
_site = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "site")
for f in glob.glob(_site + "/**/*.html", recursive=True):
    queue.append(BASE + os.path.relpath(f, _site).replace(os.sep, "/"))
while queue:
    u = queue.pop(); key = u.split("#")[0].split("?")[0]
    if key in seen: continue
    seen.add(key); st, body = get(key)
    if st != 200: broken.append((st, key)); continue
    if not key.endswith(".html"): continue
    pages += 1
    p = P(); p.feed(body.decode("utf-8", "replace"))
    d = [i for i in set(p.ids) if p.ids.count(i) > 1]
    if d: dup_ids.append((key, d))
    for tag, ref in p.refs:
        if ref.startswith(("data:", "mailto:", "javascript:")) or ref.startswith("#"): continue
        full = urllib.parse.urljoin(key, ref)
        if full.startswith(BASE):
            # only follow generated item pages a few at a time (there are hundreds); every other internal link is followed
            queue.append(full)
        elif full.startswith("http") and not re.search(r"/v/CVE-|/reports/weekly/\d", key):
            if not re.search(r"fonts\.(googleapis|gstatic)\.com", full): external.setdefault(full, key)
print(f"pages crawled: {pages}, urls checked: {len(seen)}")
print("broken internal:", broken or "none")
print("duplicate ids:", dup_ids or "none")
json.dump(external, open("quality/audit/external_links.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print(f"external links on hand-written pages: {len(external)} (written to quality/audit/external_links.json)")
