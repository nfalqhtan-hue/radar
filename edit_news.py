"""Edited Arabic headlines and summaries for the news on the site.

The hourly cycle summarizes new stories with the local model and keeps their English headline. This tool replaces both with edited text:

    python edit_news.py --list 120 > news.json      stories on the site without an Arabic headline (uid, source, headline, source text)
    python edit_news.py --apply edited.json          [{"uid": "...", "title_ar": "...", "summary": "..."}, ...]

Every text passes the same checks as the model's summaries (radar_pipeline.summary_problem): Arabic, no number, name or claim that the
source does not have. A text that fails is refused and reported; the others are stored with summary_src='edited'.
Run it while the hourly cycle is not running, then `radar_pipeline.py --export-only` rebuilds the site data."""
import argparse, json, os, re, sqlite3, sys
import radar_pipeline as rp

def pending(con, n):
    rows = con.execute("SELECT uid, type, source, published, title, text, summary, title_ar FROM items WHERE kind='news' AND status='published' "
                       "ORDER BY published DESC LIMIT ?", (n,)).fetchall()
    return [dict(r) for r in rows if not r["title_ar"]]

def problem(r, title_ar, summary):
    """Why this text cannot be published, or None."""
    src = (r["title"] or "") + " " + (r["text"] or "")
    if not title_ar or not summary: return "empty headline or summary"
    if len(title_ar) > 110: return f"headline too long ({len(title_ar)} characters)"
    if len(summary) > 420: return f"summary too long ({len(summary)} characters)"
    if title_ar.rstrip().endswith("."): return "headline ends with a full stop"
    if re.search(r"\s[-–—]\s|—", title_ar + summary): return "dash between phrases"
    return rp.summary_problem(title_ar + " " * 25 + ".", src) or rp.summary_problem(summary, src)

def apply(con, edits):
    ok, bad = 0, []
    for e in edits:
        r = con.execute("SELECT uid, title, text FROM items WHERE uid=? AND kind='news'", (e["uid"],)).fetchone()
        why = "not in the database" if not r else problem(r, (e.get("title_ar") or "").strip(), (e.get("summary") or "").strip())
        if why: bad.append((e["uid"], why)); continue
        con.execute("UPDATE items SET title_ar=?, summary=?, summary_src='edited', pending=0 WHERE uid=?", (e["title_ar"].strip(), e["summary"].strip(), e["uid"])); ok += 1
    con.commit()
    return ok, bad

def main():
    for s in (sys.stdout, sys.stderr): s.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--db", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "radar.db"))
    p.add_argument("--list", type=int, metavar="N", help="print the stories without an Arabic headline among the newest N")
    p.add_argument("--apply", metavar="FILE", help="store the edited texts of a JSON file")
    a = p.parse_args()
    con = sqlite3.connect(a.db, timeout=60); con.row_factory = sqlite3.Row
    if a.apply: rp.migrate(con)
    if a.list: print(json.dumps(pending(con, a.list), ensure_ascii=False, indent=1)); return 0
    if not a.apply: p.print_help(); return 1
    ok, bad = apply(con, json.load(open(a.apply, encoding="utf-8")))
    print(f"stored: {ok}, refused: {len(bad)}")
    for uid, why in bad: print("  ", uid, "|", why)
    return 1 if bad else 0

if __name__ == "__main__": sys.exit(main())
