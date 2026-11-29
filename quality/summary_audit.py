"""Internal review of Arabic summaries against their source text (not part of the site).

Picks a varied sample of published machine summaries (news of every type, and vulnerabilities), checks each one against
its source with automatic rules, and writes a review sheet for a human:
  - quality/audit/<date>.json   every item, its source, the automatic findings, and an empty "verdict" for the reviewer
  - quality/audit/<date>.md     the same as a readable report, with totals and the change since the previous round

Automatic checks (each says what it found; none is a final judgement):
  numbers     a number in the summary that is not in the source
  product     a Latin product / company name in the summary that is not in the source, or the vulnerability's product
              (from NVD) missing from a summary that names some other product
  claims      a technical claim (no authentication, remote, code execution, admin rights, exploited...) with no evidence
  language    letters outside Arabic and Latin, glued Arabic/Latin words, mostly English
  terms       a key English term in the source whose agreed Arabic term is missing from the summary (possible mistranslation;
              shown as "check by hand", because a good paraphrase can legitimately avoid the word)
The current publishing guard (radar_pipeline.summary_problem) is run too, so anything it would now reject is listed.
Nothing here changes the database or the site.

Usage: python quality/summary_audit.py [--n 30] [--db radar.db] [--seed YYYY-MM-DD]
"""
import os, re, sys, json, random, sqlite3, argparse
from datetime import datetime, timezone
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import radar_pipeline as rp

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "audit")
TERMS = [   # English term in the source -> Arabic forms the summary is expected to use (the pipeline's own glossary)
    (r"\bransomware\b", ("فدية",)), (r"\bphishing\b", ("تصيد",)), (r"\bmalware\b", ("خبيث", "خبيثة")),
    (r"\bdata breach\b|\bbreach(ed)?\b", ("تسريب", "اختراق")), (r"\bremote code execution\b|\bRCE\b", ("تنفيذ",)),
    (r"\bunauthenticated\b", ("دون مصادقة", "بدون مصادقة")), (r"\bSQL injection\b", ("حقن",)), (r"\bcross-site scripting\b|\bXSS\b", ("XSS", "البرمجة عبر المواقع", "حقن")),
    (r"\bdenial of service\b|\bDoS\b", ("حجب الخدمة", "رفض الخدمة", "تعطيل")), (r"\bprivilege escalation\b|\bescalate privileges\b", ("صلاحيات",)),
    (r"\bpath traversal\b|\bdirectory traversal\b", ("اجتياز", "تسلسل المسارات", "المسار")), (r"\bdeserializ", ("إلغاء التسلسل", "التسلسل")),
]
NUM = re.compile(r"\d+(?:\.\d+)?")
LATIN = re.compile(r"[A-Za-z][A-Za-z0-9\-\.]{2,}")

def findings(summary, source, product=""):
    s = summary.translate(str.maketrans("٠١٢٣٤٥٦٧٨٩", "0123456789")); src = source or ""
    out = []
    extra = {n for n in NUM.findall(s) if len(n) > 1 or "." in n} - set(NUM.findall(src))
    if extra: out.append(("numbers", "أرقام ليست في المصدر: " + ", ".join(sorted(extra))))
    src_words = {w.lower().strip(".") for w in LATIN.findall(src)}
    alien = sorted({w for w in LATIN.findall(s) if w.lower().strip(".") not in src_words and w.upper() not in ("CVE", "CVSS")})
    if alien: out.append(("product", "أسماء لاتينية ليست في المصدر: " + ", ".join(alien[:6])))
    if product and product != "غير محدد":
        main = [w for w in LATIN.findall(product) if len(w) > 3]
        if main and LATIN.search(s) and not any(w.lower() in s.lower() for w in main):
            out.append(("product", "الملخص يذكر منتجاً لكن ليس المنتج المسجّل: " + product))
    low = src.lower()
    for claim, evidence, why in rp.CLAIMS:
        if re.search(claim, s) and not re.search(evidence, low): out.append(("claims", "ادعاء بلا دليل في المصدر: " + why))
    lang = rp.summary_problem(summary, src)
    if lang and any(k in lang for k in ("حروف", "العربية", "ملتصقة", "منفرد")): out.append(("language", lang))
    for pat, ar in TERMS:
        if re.search(pat, src, re.I) and not any(a in s for a in ar):
            out.append(("terms", "تحقق يدوياً من الترجمة: المصدر يذكر «" + re.search(pat, src, re.I).group(0) + "» ولا يظهر " + " أو ".join("«" + a + "»" for a in ar)))
    return out

def sample(con, n, seed):
    rng = random.Random(seed)
    pick = []
    for typ in ("sec", "gen", "ai", "os", "dev", "fix"):
        rows = con.execute("SELECT * FROM items WHERE kind='news' AND type=? AND status='published' AND summary_src='llm' AND summary<>'' "
                           "ORDER BY published DESC LIMIT 60", (typ,)).fetchall()
        pick += rng.sample(rows, min(len(rows), max(1, n // 10)))
    vul = con.execute("SELECT * FROM items WHERE kind='vuln' AND status='published' AND summary_src='llm' AND summary<>'' ORDER BY published DESC LIMIT 400").fetchall()
    pick += rng.sample(vul, min(len(vul), max(0, n - len(pick))))
    return pick[:n]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=30); ap.add_argument("--db", default=os.path.join(os.path.dirname(HERE), "radar.db"))
    ap.add_argument("--seed", default=datetime.now(timezone.utc).strftime("%Y-%m-%d"))
    a = ap.parse_args()
    con = sqlite3.connect(f"file:{a.db}?mode=ro", uri=True); con.row_factory = sqlite3.Row
    items = []
    for r in sample(con, a.n, a.seed):
        src = (r["title"] or "") + " " + (r["text"] or "")
        f = findings(r["summary"], src, r["system"] if r["kind"] == "vuln" else "")
        items.append(dict(id=r["uid"], kind=r["kind"], type=r["type"], product=r["system"] if r["kind"] == "vuln" else "",
                          title=r["title"], source_text=(r["text"] or "")[:1200], summary=r["summary"], link=r["link"],
                          findings=[dict(check=c, detail=d) for c, d in f], verdict="", note=""))
    os.makedirs(OUT, exist_ok=True)
    day = a.seed
    totals = {}
    for it in items:
        for f in {x["check"] for x in it["findings"]}: totals[f] = totals.get(f, 0) + 1
    clean = sum(1 for it in items if not it["findings"])
    prev = sorted(fn for fn in os.listdir(OUT) if fn.endswith(".json") and fn[:-5] < day)
    prevd = json.load(open(os.path.join(OUT, prev[-1]), encoding="utf-8")) if prev else None
    round_ = dict(round=day, generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"), sample_size=len(items),
                  without_findings=clean, items_with_finding=totals, items=items,
                  instructions="Fill 'verdict' with ok / minor / wrong for each item after reading summary vs source_text; findings are hints, not judgements.")
    json.dump(round_, open(os.path.join(OUT, day + ".json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    names = dict(numbers="أرقام", product="أسماء المنتجات", claims="ادعاءات بلا دليل", language="اللغة", terms="ترجمة مصطلح (يدوي)")
    md = [f"# مراجعة جودة الملخصات: جولة {day}", "",
          f"العينة: {len(items)} ملخصاً آلياً منشوراً (أخبار من كل نوع وثغرات)، اختيرت عشوائياً ببذرة «{a.seed}» فيمكن تكرارها.",
          f"بلا أي ملاحظة آلية: {clean} من {len(items)}. الملاحظات تلميحات للمراجِع، والحكم النهائي يُكتب يدوياً في حقل verdict.", "",
          "| الفحص | عناصر فيها ملاحظة | الجولة السابقة |", "|---|---|---|"]
    for k, v in names.items():
        pv = (prevd or {}).get("items_with_finding", {}).get(k, "—") if prevd else "—"
        md.append(f"| {v} | {totals.get(k, 0)} | {pv} |")
    if prevd: md += ["", f"الجولة السابقة: {prevd['round']} (عينة {prevd['sample_size']}، بلا ملاحظة {prevd['without_findings']}). العينتان مختلفتان، فالمقارنة تقريبية."]
    md += ["", "## العناصر", ""]
    for it in items:
        md.append(f"### {it['id']} ({it['kind']}/{it['type']})" + (f" · {it['product']}" if it["product"] else ""))
        md.append(f"- العنوان: {it['title']}")
        md.append(f"- الملخص: {it['summary']}")
        md += [f"- **{names[f['check']]}:** {f['detail']}" for f in it["findings"]] or ["- لا ملاحظات آلية."]
        md.append(f"- المصدر: {it['link']}")
        md.append("")
    open(os.path.join(OUT, day + ".md"), "w", encoding="utf-8").write("\n".join(md))
    print(f"round {day}: {len(items)} items, {clean} without findings, {totals}")
    print("written:", os.path.join(OUT, day + ".json"), "and .md")

if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
