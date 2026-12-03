/* Harch Sentinel — client-side search & filters (vanilla, dependency-free).
   Index is built at generation time from data/index.json. */
(function () {
  "use strict";

  var idx = [];
  var idxEl = document.getElementById("sentinel-index");
  if (idxEl) { try { idx = JSON.parse(idxEl.textContent); } catch (e) { idx = []; } }

  /* ---------- generic table filter (vulnerabilities / advisories) ---------- */
  var table = document.getElementById("filter-table");
  if (table) {
    var rows = Array.prototype.slice.call(table.querySelectorAll("tbody tr"));
    var q = document.getElementById("q");
    var pills = Array.prototype.slice.call(document.querySelectorAll(".filter-pill"));
    var state = { q: "", kev: false, crit: false };

    function norm(s) { return (s || "").toString().toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, ""); }

    function apply() {
      var shown = 0;
      rows.forEach(function (tr) {
        var d = tr.getAttribute("data-search") || "";
        var kev = tr.getAttribute("data-kev") === "1";
        var bucket = tr.getAttribute("data-bucket") || "";
        var okQ = !state.q || norm(d).indexOf(norm(state.q)) !== -1;
        var okK = !state.kev || kev;
        var okC = !state.crit || bucket === "CRITICAL" || bucket === "HIGH";
        var ok = okQ && okK && okC;
        tr.style.display = ok ? "" : "none";
        if (ok) shown++;
      });
      var note = document.getElementById("count-note");
      if (note) note.textContent = shown + " / " + rows.length + " records shown";
    }

    if (q) q.addEventListener("input", function () { state.q = q.value; apply(); });
    pills.forEach(function (p) {
      p.addEventListener("click", function () {
        var key = p.getAttribute("data-filter");
        state[key] = !state[key];
        p.setAttribute("aria-pressed", state[key] ? "true" : "false");
        apply();
      });
    });
    apply();
  }

  /* ---------- global search page ---------- */
  var searchBox = document.getElementById("global-q");
  var results = document.getElementById("global-results");
  if (searchBox && results) {
    function esc(s) { return (s || "").replace(/[&<>"]/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]; }); }
    function bucketClass(b) {
      return { CRITICAL: "crit", HIGH: "high", ELEVATED: "elevated" }[b] || "watch";
    }
    function render(items) {
      if (!items.length) {
        results.innerHTML = '<p class="count-note">No records match this query.</p>';
        return;
      }
      results.innerHTML = items.map(function (r) {
        return '<tr><td class="num">' + esc(r.id) + '</td>' +
          '<td class="cell-title"><a href="' + esc(r.u) + '">' + esc(r.t) + '</a>' +
          '<span class="sub">' + esc(r.k) + " · source: " + esc(r.s) + (r.cv ? " · CVSS " + r.cv : "") + '</span></td>' +
          '<td>' + (r.e ? '<span class="chip kev">KEV</span> ' : "") +
          '<span class="chip ' + bucketClass(r.b) + '">' + esc(r.b) + "</span></td>" +
          '<td><span class="chip ' + esc(r.c).replace("source-confirmed", "confirmed") + '">' + esc(r.c) + "</span></td>" +
          '<td class="date">' + esc(r.d || "") + "</td></tr>";
      }).join("");
    }
    function run() {
      var v = norm(searchBox.value.trim());
      if (!v) { results.innerHTML = '<tr><td colspan="5" class="count-note">Type to search ' + idx.length + " records…</td></tr>"; return; }
      var hits = idx.filter(function (r) {
        return norm(r.t + " " + r.id + " " + r.k + " " + r.s + " " + (r.rg || []).join(" ")).indexOf(v) !== -1;
      }).sort(function (a, b) { return b.p - a.p; }).slice(0, 60);
      render(hits);
    }
    function norm(s) { return (s || "").toString().toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, ""); }
    searchBox.addEventListener("input", run);
    run();
  }
})();
