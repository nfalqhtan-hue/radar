/* [demo] Serve the frozen snapshot (window.SNAP, from snap.js) to fetch(), so the page never asks the live site for
   data and also works when opened straight from the disk. Any other request goes to the real fetch. */
(function () {
  "use strict";
  var realFetch = window.fetch ? window.fetch.bind(window) : null;
  function key(u) { return String(u && u.url || u).replace(/^\.\//, "").split("?")[0]; }
  function reply(obj) {
    var body = JSON.stringify(obj);
    return { ok: true, status: 200, json: function () { return Promise.resolve(JSON.parse(body)); }, text: function () { return Promise.resolve(body); } };
  }
  window.fetch = function (u, opt) {
    var k = key(u), S = window.SNAP || {};
    if (Object.prototype.hasOwnProperty.call(S, k)) return Promise.resolve(reply(S[k]));
    if (k === "details.json") {   // snap-details.js loads after the page; wait for it briefly
      return new Promise(function (res, rej) {
        var n = 0, t = setInterval(function () {
          if (window.SNAP && window.SNAP["details.json"]) { clearInterval(t); res(reply(window.SNAP["details.json"])); }
          else if (++n > 100) { clearInterval(t); rej(new Error("details not loaded")); }
        }, 100);
      });
    }
    return realFetch ? realFetch(u, opt) : Promise.reject(new Error("no fetch"));
  };
})();
