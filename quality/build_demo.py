#!/usr/bin/env python3
"""Build the presentation mini-site (site/demo/) from a frozen snapshot of the radar's real data.

  python quality/build_demo.py

What it does:
  - copies the main site's design files (app.css, home.css, dashboard.css, map.css) and scripts (core.js, map.js) into site/demo/assets/,
    so the demo looks exactly like the main site but never changes when the main site changes;
  - patches the copy of core.js: links to other pages point at the main site, no visit counter, no "save" button;
  - freezes the current real data (data.json, details.json, map.json, world.json, learn/index.json) into
    site/demo/assets/snap.js and snap-details.js. shim.js serves them to fetch(), so the demo also works offline
    (opened straight from the disk) and the hourly update never touches it.

Run it again (e.g. on the morning of the presentation) to take a newer snapshot. Nothing is invented: every number and
item comes from the radar's own published files at the moment of the snapshot.
"""
import json, os, shutil, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SITE = os.path.join(ROOT, "site")
DEMO = os.path.join(SITE, "demo")
AS = os.path.join(DEMO, "assets")
MAIN = "https://nfalqhtan-hue.github.io/radar/"


def load(rel):
    with open(os.path.join(SITE, rel), encoding="utf-8") as f: return json.load(f)


def patch(src, pairs):
    for a, b in pairs:
        n = src.count(a)
        if n != 1: sys.exit(f"core.js patch expected 1 match, found {n}: {a[:60]}")
        src = src.replace(a, b)
    return src


def main():
    os.makedirs(AS, exist_ok=True)
    for name in ("app.css", "home.css", "dashboard.css", "map.css", "map.js"):
        shutil.copyfile(os.path.join(SITE, "assets", name), os.path.join(AS, name))

    core = "\n".join(open(os.path.join(SITE, "assets", n), encoding="utf-8").read() for n in ("core.js", "detail.js"))   # the demo keeps both in one file
    core = patch(core, [
        ('var R = window.Radar = {};', 'var R = window.Radar = {};\n  var MAIN = "' + MAIN + '";   // [demo] other pages live on the main site'),
        ('pg.href = "v/" +', 'pg.href = MAIN + "v/" +'),
        ('a.href = "learn.html#t-" +', 'a.href = MAIN + "learn.html#t-" +'),
        ('a.href = "learn/" + sl', 'a.href = MAIN + "learn/" + sl'),
        ('else a.href = (location.pathname.indexOf("/v/") >= 0 ? "../" : "") + "index.html#v="', 'else a.href = MAIN + "index.html#v="'),
        ('if (detailsP || !/^CVE', 'if (true || !/^CVE'),   # [demo] details come from the snapshot
        ('    links.appendChild(sv2);\n', '    /* [demo] no "save" button */\n'),
        ('if (location.hostname === "nfalqhtan-hue.github.io" && navigator.doNotTrack !== "1")', 'if (false)   /* [demo] no visit counter */'),
    ])
    open(os.path.join(AS, "core.js"), "w", encoding="utf-8").write("/* Copy of the main site's core.js, patched by quality/build_demo.py. Do not edit by hand. */\n" + core)

    data = load("data.json")
    det = load("details.json")
    ids = {i["id"] for i in data["items"]}
    det["items"] = {k: v for k, v in det["items"].items() if k in ids}
    snap = {"data.json": data, "map.json": load("map.json"), "assets/world.json": load("assets/world.json"),
            "learn/index.json": load("learn/index.json")}
    dump = lambda o: json.dumps(o, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    open(os.path.join(AS, "snap.js"), "w", encoding="utf-8").write(
        "/* Frozen snapshot of the radar's real data, taken " + data["generated_at"] + " by quality/build_demo.py */\nwindow.SNAP=" + dump(snap) + ";\n")
    open(os.path.join(AS, "snap-details.js"), "w", encoding="utf-8").write(
        "/* Details for the snapshot's items (same snapshot as snap.js) */\n(window.SNAP=window.SNAP||{})[\"details.json\"]=" + dump(det) + ";\n")
    sizes = {n: os.path.getsize(os.path.join(AS, n)) // 1024 for n in ("snap.js", "snap-details.js")}
    print(f"snapshot {data['generated_at']}: {len(data['items'])} items, {len(det['items'])} details, {sizes} KB")


if __name__ == "__main__":
    main()
