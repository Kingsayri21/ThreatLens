/*
graphs.js — draws the four charts on the Graphs page as plain SVG.

We used to load Chart.js from a CDN here. That's one more thing that can
fail on a locked-down network or when there's just no internet at the
moment (which is exactly what happened during testing — the whole page
went blank because Chart.js never loaded and everything downstream broke).
These four chart types are simple enough to just draw ourselves, so now
nothing on this page depends on the network at all.
*/

const palette = {
  primary: "#2FD8C4",
  warn: "#E8AE4D",
  purple: "#9A8CFF",
  safe: "#45C48A",
  danger: "#F2596B",
  text: "#90A0B5",
  grid: "rgba(255,255,255,0.09)",
};

const modelColors = { gradient_boosting: palette.primary, mlp: palette.warn, xgboost: palette.purple };
const balanceColors = { benign: palette.safe, phishing: palette.danger, malware: palette.purple, defacement: palette.warn };

function availableModels() {
  return Object.entries(metrics.models || {}).filter(([_, m]) => m.available);
}

function svgEl(tag, attrs) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const k in attrs) el.setAttribute(k, attrs[k]);
  return el;
}

function legend(container, entries) {
  const wrap = document.createElement("div");
  wrap.style.cssText = "display:flex; gap:16px; flex-wrap:wrap; margin-top:12px; font-size:12px; color:" + palette.text + ";";
  entries.forEach(([label, color]) => {
    const item = document.createElement("div");
    item.style.cssText = "display:flex; align-items:center; gap:6px;";
    item.innerHTML = `<span style="width:9px;height:9px;border-radius:2px;background:${color};display:inline-block;"></span>${label}`;
    wrap.appendChild(item);
  });
  container.appendChild(wrap);
}

// ---- 1. grouped bar chart: model comparison ----
function drawBarChart(containerId) {
  const container = document.getElementById(containerId);
  const am = availableModels();
  if (am.length === 0) { container.textContent = "No trained models to compare."; return; }

  const groupLabels = ["Accuracy", "Precision", "Recall", "F1"];
  const W = 560, H = 260, padL = 34, padB = 24, padT = 10, padR = 10;
  const plotW = W - padL - padR, plotH = H - padT - padB;
  const groupW = plotW / groupLabels.length;
  const barW = Math.min(22, (groupW - 16) / am.length);

  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", height: "auto", style: "max-height:260px;" });

  // gridlines + y labels (0/25/50/75/100%)
  [0, 25, 50, 75, 100].forEach(v => {
    const y = padT + plotH - (v / 100) * plotH;
    svg.appendChild(svgEl("line", { x1: padL, x2: W - padR, y1: y, y2: y, stroke: palette.grid, "stroke-width": 1 }));
    const t = svgEl("text", { x: padL - 8, y: y + 4, "text-anchor": "end", "font-size": 10, fill: palette.text });
    t.textContent = v + "%";
    svg.appendChild(t);
  });

  groupLabels.forEach((label, gi) => {
    const groupX = padL + gi * groupW;
    am.forEach(([key, m], si) => {
      const keys = ["accuracy", "precision_macro", "recall_macro", "f1_macro"];
      const val = (m[keys[gi]] || 0) * 100;
      const barH = (val / 100) * plotH;
      const x = groupX + (groupW - am.length * barW) / 2 + si * barW;
      const y = padT + plotH - barH;
      svg.appendChild(svgEl("rect", { x, y, width: barW - 3, height: barH, fill: modelColors[key] || palette.primary, rx: 2 }));
    });
    const lbl = svgEl("text", { x: groupX + groupW / 2, y: H - 6, "text-anchor": "middle", "font-size": 11, fill: palette.text });
    lbl.textContent = label;
    svg.appendChild(lbl);
  });

  container.appendChild(svg);
  legend(container, am.map(([key, m]) => [m.label, modelColors[key] || palette.primary]));
}

// ---- 2. line chart: ROC curves ----
function drawRocChart(containerId) {
  const container = document.getElementById(containerId);
  const am = availableModels();
  if (am.length === 0) { container.textContent = "No trained models to compare."; return; }

  const W = 560, H = 260, pad = 34;
  const plotW = W - pad * 2, plotH = H - pad - 20;
  const x = v => pad + v * plotW;
  const y = v => pad - 10 + plotH - v * plotH;

  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", height: "auto", style: "max-height:260px;" });

  [0, 0.25, 0.5, 0.75, 1].forEach(v => {
    svg.appendChild(svgEl("line", { x1: x(0), x2: x(1), y1: y(v), y2: y(v), stroke: palette.grid, "stroke-width": 1 }));
    const t = svgEl("text", { x: x(0) - 8, y: y(v) + 4, "text-anchor": "end", "font-size": 9, fill: palette.text });
    t.textContent = v;
    svg.appendChild(t);
  });

  svg.appendChild(svgEl("line", { x1: x(0), x2: x(1), y1: y(0), y2: y(1), stroke: palette.text, "stroke-width": 1, "stroke-dasharray": "3,3", opacity: 0.5 }));

  am.forEach(([key, m]) => {
    const pts = m.roc.fpr.map((f, i) => `${x(f)},${y(m.roc.tpr[i])}`).join(" ");
    svg.appendChild(svgEl("polyline", { points: pts, fill: "none", stroke: modelColors[key] || palette.primary, "stroke-width": 2 }));
  });

  const xl = svgEl("text", { x: W / 2, y: H - 2, "text-anchor": "middle", "font-size": 10, fill: palette.text });
  xl.textContent = "False positive rate";
  svg.appendChild(xl);

  container.appendChild(svg);
  legend(container, am.map(([key, m]) => [`${m.label} (AUC ${m.roc.auc})`, modelColors[key] || palette.primary]));
}

// ---- 3. donut: class balance ----
function drawDonutChart(containerId) {
  const container = document.getElementById(containerId);
  const data = metrics.class_balance_used || {};
  const labels = Object.keys(data);
  if (labels.length === 0) { container.textContent = "No dataset info available."; return; }

  const total = labels.reduce((s, l) => s + data[l], 0);
  const W = 260, H = 260, cx = W / 2, cy = H / 2, r = 80, sw = 30;
  const circumference = 2 * Math.PI * r;

  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", height: "auto", style: "max-height:260px; display:block; margin:0 auto;" });
  let offset = 0;
  labels.forEach(l => {
    const frac = data[l] / total;
    const dash = frac * circumference;
    const circle = svgEl("circle", {
      cx, cy, r, fill: "none",
      stroke: balanceColors[l] || palette.primary,
      "stroke-width": sw,
      "stroke-dasharray": `${dash} ${circumference - dash}`,
      "stroke-dashoffset": -offset,
      transform: `rotate(-90 ${cx} ${cy})`,
    });
    svg.appendChild(circle);
    offset += dash;
  });

  container.appendChild(svg);
  legend(container, labels.map(l => [`${l} (${data[l]})`, balanceColors[l] || palette.primary]));
}

// ---- 4. horizontal bar: feature importance ----
function drawImportanceChart(containerId) {
  const container = document.getElementById(containerId);
  const fi = metrics.feature_importance || [];
  if (fi.length === 0) { container.textContent = "No feature importance data available."; return; }

  const W = 560, rowH = 22, padL = 130, padR = 40;
  const H = fi.length * rowH + 10;
  const maxVal = Math.max(...fi.map(f => f.importance)) || 1;
  const plotW = W - padL - padR;

  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", height: "auto" });

  fi.forEach((f, i) => {
    const y = i * rowH + 4;
    const barW = (f.importance / maxVal) * plotW;
    const label = svgEl("text", { x: padL - 8, y: y + 11, "text-anchor": "end", "font-size": 11, fill: palette.text });
    label.textContent = f.feature;
    svg.appendChild(label);
    svg.appendChild(svgEl("rect", { x: padL, y, width: Math.max(barW, 1), height: rowH - 8, fill: palette.primary, rx: 2 }));
    const val = svgEl("text", { x: padL + barW + 6, y: y + 11, "font-size": 10, fill: palette.text });
    val.textContent = f.importance.toFixed(3);
    svg.appendChild(val);
  });

  container.appendChild(svg);
}

document.addEventListener("DOMContentLoaded", () => {
  if (!metrics.models) return;
  drawBarChart("metricsChart");
  drawRocChart("rocChart");
  drawDonutChart("balanceChart");
  drawImportanceChart("importanceChart");
});
