document.addEventListener("DOMContentLoaded", () => {
  const btn = document.getElementById("scan-btn");
  const input = document.getElementById("url-input");
  const modelSelect = document.getElementById("model-select");
  const resultPanel = document.getElementById("result-panel");
  const stamp = document.getElementById("stamp");
  const resultModel = document.getElementById("result-model");
  const resultConfidence = document.getElementById("result-confidence");
  const resultUrl = document.getElementById("result-url");
  const probabilitiesEl = document.getElementById("probabilities");
  const signalsEl = document.getElementById("signals");

  document.querySelectorAll(".example").forEach(el => {
    el.addEventListener("click", () => {
      input.value = el.dataset.url;
      input.focus();
    });
  });

async function runScan() {
    const url = input.value.trim();
    if (!url) return;

    btn.disabled = true;
    btn.textContent = "Scanning…";

    try {
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url, model: modelSelect.value }),
      });
      const data = await res.json();

      if (!res.ok) {
        throw new Error(data.error || "Scan failed.");
      }

      stamp.textContent = data.prediction.toUpperCase();
      stamp.className = "stamp " + data.prediction;
      resultModel.textContent = data.model_used;
      resultConfidence.textContent = (data.confidence * 100).toFixed(1) + "%";
      resultUrl.textContent = data.url;

      const noteEl = document.getElementById("override-note");
      if (data.override_note) {
        noteEl.textContent = data.override_note;
        noteEl.style.display = "block";
      } else {
        noteEl.style.display = "none";
      }

      probabilitiesEl.innerHTML = "";
      Object.entries(data.class_probabilities)
        .sort((a, b) => b[1] - a[1])
        .forEach(([cls, p]) => {
          const pct = (p * 100).toFixed(1);
          const row = document.createElement("div");
          row.style.cssText = "display:flex; align-items:center; gap:10px; font-size:12.5px; margin-bottom:6px;";
          row.innerHTML = `
            <span style="width:74px; text-transform:capitalize; color:var(--text-muted);">${cls}</span>
            <span style="flex:1; height:6px; background:var(--hairline); border-radius:3px; overflow:hidden;">
              <span style="display:block; height:100%; width:${pct}%; background:var(--primary);"></span>
            </span>
            <span style="font-family:var(--font-mono); color:var(--text-faint); width:44px; text-align:right;">${pct}%</span>
          `;
          probabilitiesEl.appendChild(row);
        });

      signalsEl.innerHTML = "";
      if (!data.flagged_signals || data.flagged_signals.length === 0) {
        signalsEl.innerHTML = '<div class="signal-row"><span class="mark ok"><svg width="13" height="13" viewBox="0 0 24 24" fill="none"><path d="M5 13l4 4L19 7" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/></svg></span><span class="name">Nothing unusual turned up in the URL structure itself.</span></div>';
      } else {
        data.flagged_signals.forEach(text => {
          const row = document.createElement("div");
          row.className = "signal-row";
          row.innerHTML = `<span class="mark">!</span><span class="name">${text}</span>`;
          signalsEl.appendChild(row);
        });
      }

      resultPanel.style.display = "block";
    } catch (err) {
      stamp.textContent = "ERROR";
      stamp.className = "stamp phishing";
      resultModel.textContent = "—";
      resultConfidence.textContent = "—";
      resultUrl.textContent = err.message;
      document.getElementById("override-note").style.display = "none";
      probabilitiesEl.innerHTML = "";
      signalsEl.innerHTML = "";
      resultPanel.style.display = "block";
    } finally {
      btn.disabled = false;
      btn.textContent = "Analyze URL";
    }
  }

  btn.addEventListener("click", runScan);
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") runScan();
  });
});
