/* [demo] Apply the saved light/dark choice before the page paints (same key as the main site). */
try { var t = localStorage.getItem("radar-theme"); if (t === "dark" || t === "light") document.documentElement.dataset.theme = t; } catch (e) {}
