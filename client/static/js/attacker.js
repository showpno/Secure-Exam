// Attacker screen: run the real attack asynchronously and render live results.
// Nothing here fabricates values; it only displays what the server computed.
(function () {
  "use strict";
  var csrf = document.currentScript.getAttribute("data-csrf");

  function esc(s) {
    return String(s).replace(/[&<>"]/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c];
    });
  }

  function cell(label, val) {
    return '<div class="cell"><div class="label">' + esc(label) +
      '</div><div class="val">' + esc(val) + "</div></div>";
  }

  function updateComparison(row) {
    if (!row) return;
    var tr = document.querySelector('#comparison tr[data-target="' + row.target_key + '"]');
    if (!tr) return;
    tr.querySelector(".c-nsize").textContent = row.n_size;
    var fact = tr.querySelector(".c-factored");
    var res = tr.querySelector(".c-result");
    fact.textContent = row.factored;
    res.innerHTML = row.result === "Broken"
      ? '<span class="pill broken">Broken</span>'
      : (row.result === "Secure" ? '<span class="pill secure">Secure</span>' : esc(row.result));
  }

  function renderToy(container, job) {
    var r = job.result;
    var html = '<div class="result-grid">';
    html += cell("Prime p", r.p);
    html += cell("Prime q", r.q);
    html += cell("Private exponent d", r.d);
    html += cell("Recovered AES key", r.aes_key_hex);
    html += cell("Trial divisions", r.divisions);
    html += cell("Factor time (s)", Number(r.factor_seconds).toFixed(4));
    html += cell("Total recover time (s)", Number(r.total_seconds).toFixed(4));
    html += cell("Paper decrypted", r.paper_decrypted ? "yes (" + r.recovered_paper_len + " bytes)" : "no");
    html += "</div>";
    if (r.paper_decrypted && r.recovered_text) {
      html += '<p class="eyebrow">Recovered paper (text decrypted with the recovered key)</p>' +
        '<pre class="recovered">' + esc(r.recovered_text) + "</pre>";
    }
    if (r.paper_decrypted) {
      html += '<div class="row-actions"><a class="btn secondary" href="/attacker/job/' +
        encodeURIComponent(job.job_id) + '/paper">Download recovered paper</a></div>';
    }
    if (r.error) html += '<div class="error-box">' + esc(r.error) + "</div>";
    container.innerHTML = html;
  }

  function renderReal(container, job) {
    var r = job.result;
    var html = '<div class="result-grid">';
    html += cell("Factored?", "No — stopped at " + Math.round(r.time_limit_s) + " s");
    html += cell("Trial divisions in window", r.divisions);
    html += cell("Elapsed (s)", Number(r.elapsed_seconds).toFixed(2));
    html += cell("Asymptotic estimate", "~2^" + r.estimate_exponent + " divisions");
    html += "</div>";
    html += '<p class="help">' + esc(r.estimate_text) + "</p>";
    container.innerHTML = html;
  }

  function poll(jobId, row, weak, spinnerEl, resultEl, btn, benchMsg) {
    fetch("/attacker/job/" + encodeURIComponent(jobId))
      .then(function (r) { return r.json(); })
      .then(function (job) {
        job.job_id = jobId;
        if (job.status === "running") {
          if (!weak) benchMsg.textContent = "Benchmarking the 2048-bit key (up to 60 s)…";
          setTimeout(function () { poll(jobId, row, weak, spinnerEl, resultEl, btn, benchMsg); }, weak ? 400 : 1000);
          return;
        }
        spinnerEl.style.display = "none";
        btn.disabled = false;
        if (job.status === "error") {
          resultEl.innerHTML = '<div class="error-box">' + esc(job.result.error) + "</div>";
          return;
        }
        if (job.kind === "toy") renderToy(resultEl, job);
        else renderReal(resultEl, job);
        updateComparison(job.table_row);
      })
      .catch(function (e) {
        spinnerEl.style.display = "none";
        btn.disabled = false;
        resultEl.innerHTML = '<div class="error-box">Attack request failed: ' + esc(e) + "</div>";
      });
  }

  document.querySelectorAll(".try-break").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var row = btn.getAttribute("data-row");
      var weak = btn.getAttribute("data-weak") === "1";
      var spinnerEl = document.querySelector('.benchmarking[data-for="' + row + '"]');
      var benchMsg = spinnerEl.querySelector(".bench-msg");
      var resultEl = document.querySelector('.break-result[data-for="' + row + '"]');
      resultEl.innerHTML = "";
      spinnerEl.style.display = "flex";
      benchMsg.textContent = weak ? "Factoring the weak key…" : "Starting benchmark…";
      btn.disabled = true;
      fetch("/attacker/break/" + encodeURIComponent(row), {
        method: "POST",
        headers: { "X-CSRF-Token": csrf, "Content-Type": "application/x-www-form-urlencoded" },
        body: "csrf_token=" + encodeURIComponent(csrf)
      })
        .then(function (r) { return r.json(); })
        .then(function (resp) {
          if (!resp.job_id) throw (resp.error || "request refused");
          poll(resp.job_id, row, weak, spinnerEl, resultEl, btn, benchMsg);
        })
        .catch(function (e) {
          spinnerEl.style.display = "none";
          btn.disabled = false;
          resultEl.innerHTML = '<div class="error-box">Could not start attack: ' + esc(e) + "</div>";
        });
    });
  });
})();
