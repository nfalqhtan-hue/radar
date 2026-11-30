#!/usr/bin/env python3
"""Private Telegram notices for the radar's owner (not public alerts).

The bot writes only to TELEGRAM_CHAT_ID, which is the owner's private chat. Vulnerabilities are NOT sent here
(they live on the site); the bot reports what the automation did:

  python notify.py cycle --pipeline 0 --push ok    hourly cycle finished (called by update_site.bat)
  python notify.py video PATH [--title T] [--url U]  a video was published (sends the video itself)
  python notify.py text "message"                    any short notice

x_post.py imports tweet_posted() / tweet_failed() from here after each X post.
Keys come only from environment variables TELEGRAM_TOKEN and TELEGRAM_CHAT_ID and are never printed.
Standard library only. A failed notice never stops the job that called it.
"""
import os, sys, json, uuid, argparse, mimetypes, urllib.request
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.abspath(__file__))
STATUS = os.path.join(ROOT, "_work", "last_cycle.json")
RIYADH = timezone(timedelta(hours=3))
SITE_URL = "https://nfalqhtan-hue.github.io/radar/"
X_USER = "AB1PPI"
VIDEO_LIMIT = 49 * 1024 * 1024        # Telegram bots can upload up to 50 MB


def _cfg():
    t, c = os.environ.get("TELEGRAM_TOKEN", "").strip(), os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    return (t, c) if t and c else (None, None)


def _post(method, body, headers):
    token, _ = _cfg()
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/{method}", data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=120) as r:
        d = json.loads(r.read() or b"{}")
    if not d.get("ok"): raise RuntimeError(f"telegram {method}: {d.get('description', 'failed')}")
    return True


def send_text(text):
    token, chat = _cfg()
    if not token: return False
    return _post("sendMessage", json.dumps({"chat_id": chat, "text": text[:4096], "disable_web_page_preview": True}).encode(),
                 {"Content-Type": "application/json"})


def send_file(kind, path, caption=""):
    """kind: 'photo' or 'video'. Caption is cut to Telegram's 1024 characters."""
    token, chat = _cfg()
    if not token: return False
    b = uuid.uuid4().hex
    fields = {"chat_id": chat, "caption": caption[:1024]}
    if kind == "video": fields["supports_streaming"] = "true"
    parts = [f"--{b}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode() for k, v in fields.items()]
    ctype = mimetypes.guess_type(path)[0] or "application/octet-stream"
    parts += [f"--{b}\r\nContent-Disposition: form-data; name=\"{kind}\"; filename=\"{os.path.basename(path)}\"\r\n"
              f"Content-Type: {ctype}\r\n\r\n".encode(), open(path, "rb").read(), f"\r\n--{b}--\r\n".encode()]
    return _post("sendPhoto" if kind == "photo" else "sendVideo", b"".join(parts), {"Content-Type": f"multipart/form-data; boundary={b}"})


def safe(fn, *a):
    """Run a send and swallow errors (a notice must never break the job). Returns True when sent."""
    try: return bool(fn(*a))
    except Exception as e:
        print("notify failed:", str(e)[:200]); return False


def _now(): return datetime.now(RIYADH).strftime("%Y-%m-%d %H:%M")


# ---------------------------------------------------------------- message texts
STAGES = {"kev": "CISA KEV", "nvd": "NVD", "rss": "الأخبار", "upd": "التحديثات", "llm": "التلخيص", "llm_quality": "جودة التلخيص",
          "nvd_refresh": "إعادة فحص NVD", "links": "فحص الروابط", "enrich": "إثراء NVD"}


def cycle_text(st, pipeline_rc, push):
    """Arabic summary of one hourly cycle. st is the pipeline's status dict (may be None if it crashed)."""
    if pipeline_rc != 0 or st is None:
        return f"❌ دورة رادار فشلت ({_now()})\nخط المعالجة توقف قبل ما يكمل، والتفاصيل في update_site.log"
    errs = st.get("errors") or []
    stages = sorted({e.split(":", 1)[0] for e in errs})
    fetch_fail = [s for s in stages if s in ("kev", "nvd", "rss", "upd")]
    ok = push == "ok" and not fetch_fail
    head = f"✅ اكتملت دورة رادار بنجاح ({_now()})" if ok else f"⚠️ اكتملت دورة رادار مع ملاحظات ({_now()})"
    lines = [head,
             f"عناصر جديدة: {st.get('new', 0)} (نُشر {st.get('published', 0)}، وللمراجعة {st.get('review', 0)})",
             f"تلخيصات بالنموذج: {st.get('llm_calls', 0)}",
             "الرفع للموقع: تم" if push == "ok" else "الرفع للموقع: فشل، وبيعيد المحاولة الدورة الجاية"]
    if stages:
        lines.append(f"أخطاء: {len(errs)} في " + "، ".join(STAGES.get(s, s) for s in stages))
    return "\n".join(lines)


def tweet_posted(text, tweet_id, card=None):
    cap = f"🐦 تم نشر تغريدة في X ({_now()})\nhttps://x.com/{X_USER}/status/{tweet_id}\n\n{text}"
    if card and os.path.exists(card) and safe(send_file, "photo", card, cap): return True
    return safe(send_text, cap)


def tweet_failed(reason):
    return safe(send_text, f"❌ فشل نشر تغريدة اليوم في X ({_now()})\n{str(reason)[:300]}")


def tweet_skipped():
    return safe(send_text, f"ℹ️ ما نُشرت تغريدة اليوم ({_now()}): ما فيه خبر تقني أو أمني جديد لم يُنشر من قبل")


def video_posted(path, title="", url=""):
    cap = "\n".join(x for x in (f"🎬 تم نشر فيديو ({_now()})", title, url) if x)
    if os.path.getsize(path) <= VIDEO_LIMIT and safe(send_file, "video", path, cap): return True
    return safe(send_text, cap + "\n(الملف أكبر من حد تيليقرام، فما أرسلته)")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("cycle"); c.add_argument("--pipeline", type=int, default=0); c.add_argument("--push", default="ok")
    v = sub.add_parser("video"); v.add_argument("path"); v.add_argument("--title", default=""); v.add_argument("--url", default="")
    t = sub.add_parser("text"); t.add_argument("message")
    a = ap.parse_args()
    if not _cfg()[0]: print("telegram: off (no TELEGRAM_TOKEN / TELEGRAM_CHAT_ID)"); return
    if a.cmd == "cycle":
        try: st = json.load(open(STATUS, encoding="utf-8"))
        except (OSError, ValueError): st = None
        print("notice sent" if safe(send_text, cycle_text(st, a.pipeline, a.push)) else "notice not sent")
    elif a.cmd == "video":
        print("video sent" if video_posted(a.path, a.title, a.url) else "video not sent")
    else:
        print("sent" if safe(send_text, a.message) else "not sent")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
