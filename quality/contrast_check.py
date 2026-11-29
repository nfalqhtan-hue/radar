"""WCAG 2.x contrast check for the site's colour tokens (light and dark themes).

Checks every severity / status colour as text on the page background, on a card (surface), and inside its own tinted
pill (color-mix(c 14%, surface)), plus body and muted text. Also reports how far apart neighbouring severity colours
are (CIEDE76 in Lab), so "high" and "medium" stay distinguishable. Run: python quality/contrast_check.py
"""
import sys

THEMES = {
    "light": dict(bg="#EEF1F5", surface="#FFFFFF", text="#17213A", muted="#586379",
                  sev=dict(critical="#B3261E", high="#995700", medium="#6B6B00", low="#276B43", unknown="#566074", news="#7E5A22")),
    "dark": dict(bg="#0C1424", surface="#121D33", text="#E6EAF2", muted="#9DA8BD",
                 sev=dict(critical="#FF6B66", high="#FF9F4D", medium="#E8C547", low="#5FCB8D", unknown="#A3ADBF", news="#D7AE6E")),
}
if len(sys.argv) > 1 and sys.argv[1] == "--old":   # the palette before 2026-11-29, for comparison
    THEMES["light"]["sev"].update(high="#974203", medium="#765A00")

def rgb(h): h = h.lstrip("#"); return [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
def lin(c): return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
def lum(h): r, g, b = map(lin, rgb(h)); return 0.2126 * r + 0.7152 * g + 0.0722 * b
def ratio(a, b): la, lb = sorted((lum(a), lum(b)), reverse=True); return (la + 0.05) / (lb + 0.05)
def mix(a, b, t):   # t of a over b, in sRGB like color-mix(in srgb, a t, b)
    A, B = rgb(a), rgb(b); return "#" + "".join(f"{round((x * t + y * (1 - t)) * 255):02X}" for x, y in zip(A, B))
def lab(h):
    r, g, b = map(lin, rgb(h))
    x, y, z = (0.4124 * r + 0.3576 * g + 0.1805 * b) / 0.95047, 0.2126 * r + 0.7152 * g + 0.0722 * b, (0.0193 * r + 0.1192 * g + 0.9505 * b) / 1.08883
    f = lambda t: t ** (1 / 3) if t > 0.008856 else 7.787 * t + 16 / 116
    return 116 * f(y) - 16, 500 * (f(x) - f(y)), 200 * (f(y) - f(z))
def de(a, b): return sum((p - q) ** 2 for p, q in zip(lab(a), lab(b))) ** 0.5

fails = 0
for name, t in THEMES.items():
    print(f"\n== {name} ==")
    for k in ("text", "muted"):
        for bgk in ("bg", "surface"):
            r = ratio(t[k], t[bgk]); ok = r >= 4.5; fails += not ok
            print(f"{k:8} on {bgk:7} {r:5.2f} {'ok' if ok else 'FAIL'}")
    for k, c in t["sev"].items():
        pill = mix(c, t["surface"], 0.14)
        rs = [ratio(c, t["bg"]), ratio(c, t["surface"]), ratio(c, pill)]
        ok = min(rs) >= 4.5; fails += not ok
        print(f"{k:8} {c}  on bg {rs[0]:5.2f}  on card {rs[1]:5.2f}  in pill {rs[2]:5.2f}  {'ok' if ok else 'FAIL (needs 4.5)'}")
    order = ["critical", "high", "medium", "low"]
    for a, b in zip(order, order[1:]):
        d = de(t["sev"][a], t["sev"][b]); ok = d >= 20; fails += not ok
        print(f"distance {a}-{b}: {d:5.1f} {'ok' if ok else 'TOO CLOSE (want >= 20)'}")
print(f"\n{'all checks passed' if not fails else str(fails) + ' problem(s)'}")
sys.exit(1 if fails else 0)
