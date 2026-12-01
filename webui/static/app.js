const $ = (sel) => document.querySelector(sel);
const state = { jobId: null, job: null, findings: [], filter: "all" };

const SEV_CN = { critical: "严重", high: "高危", medium: "中危", low: "低危", info: "信息" };

function toast(text, ms = 2400) {
  const el = $("#toast");
  el.textContent = text;
  el.hidden = false;
  clearTimeout(el._t);
  el._t = setTimeout(() => (el.hidden = true), ms);
}

function setStage(stage) {
  const map = { builtin: "内置检查", nuclei: "nuclei 扫描", analyze: "去重分析", done: "完成" };
  const order = ["builtin", "nuclei", "analyze"];
  document.querySelectorAll(".step").forEach((el) => {
    const name = el.dataset.step;
    el.classList.toggle("done", stage === "done" || order.indexOf(name) < order.indexOf(stage));
    el.classList.toggle("active", name === stage);
  });
  $("#progress-text").textContent = map[stage] ? `${map[stage]}…` : stage;
}

async function startScan() {
  const target = $("#target").value.trim();
  if (!target) return toast("先填一个目标地址");
  const btn = $("#scan-btn");
  btn.disabled = true;
  btn.querySelector(".btn-label").textContent = "扫描中";
  btn.querySelector(".btn-spinner").hidden = false;
  $("#error").hidden = true;
  $("#results").hidden = true;
  $("#progress").hidden = false;
  $("#bar-fill").style.width = "6%";
  setStage("builtin");

  try {
    const res = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "启动失败");
    state.jobId = data.job_id;
    poll();
  } catch (err) {
    showError(err.message);
    resetButton();
  }
}

function showError(msg) {
  const el = $("#error");
  el.textContent = msg;
  el.hidden = false;
  $("#progress").hidden = true;
}

function resetButton() {
  const btn = $("#scan-btn");
  btn.disabled = false;
  btn.querySelector(".btn-label").textContent = "扫描";
  btn.querySelector(".btn-spinner").hidden = true;
}

async function poll() {
  if (!state.jobId) return;
  try {
    const res = await fetch(`/api/scan/${state.jobId}`);
    const job = await res.json();
    state.job = job;
    $("#bar-fill").style.width = `${Math.max(6, job.progress)}%`;
    setStage(job.stage);

    if (job.status === "done") {
      state.findings = job.findings || [];
      renderResults(job);
      resetButton();
      return;
    }
    if (job.status === "error") {
      showError(job.error || "扫描失败");
      resetButton();
      return;
    }
    setTimeout(poll, 600);
  } catch (err) {
    showError("轮询失败：" + err.message);
    resetButton();
  }
}

function renderResults(job) {
  $("#results").hidden = false;
  $("#result-target").textContent = `${job.target} · 内置 ${job.builtin_count} / nuclei ${job.nuclei_count} · 合并 ${job.summary.total} 条`;
  const s = job.summary || {};
  const cards = [
    { num: s.total || 0, lbl: "总数", cls: "" },
    { num: (s.critical || 0) + (s.high || 0), lbl: "高危", cls: "hot" },
    { num: s.medium || 0, lbl: "中危", cls: "warn" },
    { num: (s.low || 0) + (s.info || 0), lbl: "低危 / 信息", cls: "cool" },
  ];
  $("#stats").innerHTML = cards
    .map((c) => `<div class="stat ${c.cls}"><div class="num">${c.num}</div><div class="lbl">${c.lbl}</div></div>`)
    .join("");

  renderFilters();
  renderTable();
  toast("完成，共 " + (s.total || 0) + " 条");
  if (!new URLSearchParams(location.search).has("demo")) {
    $("#results").scrollIntoView({ behavior: "smooth", block: "start" });
  }
}

function renderFilters() {
  const counts = {};
  state.findings.forEach((f) => (counts[f.severity] = (counts[f.severity] || 0) + 1));
  const items = [
    { key: "all", label: `全部 ${state.findings.length}` },
    { key: "high", label: `高危 ${(counts.critical || 0) + (counts.high || 0)}` },
    { key: "medium", label: `中危 ${counts.medium || 0}` },
    { key: "low", label: `低危 ${counts.low || 0}` },
    { key: "info", label: `信息 ${counts.info || 0}` },
  ];
  $("#filters").innerHTML = items
    .map((i) => `<button class="chip ${state.filter === i.key ? "on" : ""}" data-filter="${i.key}">${i.label}</button>`)
    .join("");
  $("#filters").querySelectorAll(".chip").forEach((el) =>
    el.addEventListener("click", () => {
      state.filter = el.dataset.filter;
      renderFilters();
      renderTable();
    })
  );
}

function filtered() {
  if (state.filter === "all") return state.findings;
  if (state.filter === "high") return state.findings.filter((f) => f.severity === "critical" || f.severity === "high");
  return state.findings.filter((f) => f.severity === state.filter);
}

function renderTable() {
  const rows = filtered();
  $("#panel-meta").textContent = `${rows.length} / ${state.findings.length}`;
  if (!rows.length) {
    $("#findings-body").innerHTML = `<tr><td colspan="4" style="text-align:center;color:var(--muted);padding:26px">没有匹配的条目</td></tr>`;
    return;
  }
  $("#findings-body").innerHTML = rows
    .map(
      (f) => `<tr data-i="${state.findings.indexOf(f)}">
        <td><span class="badge ${f.severity}">${SEV_CN[f.severity] || f.severity}</span></td>
        <td>${escapeHtml(f.title)}</td>
        <td>${escapeHtml(f.evidence || "-")}</td>
        <td>${escapeHtml(f.remediation || "-")}</td>
      </tr>`
    )
    .join("");
  $("#findings-body").querySelectorAll("tr").forEach((tr) =>
    tr.addEventListener("click", () => openDrawer(state.findings[Number(tr.dataset.i)]))
  );
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function openDrawer(f) {
  if (!f) return;
  $("#drawer-sev").className = "badge " + f.severity;
  $("#drawer-sev").textContent = SEV_CN[f.severity] || f.severity;
  $("#drawer-title").textContent = f.title;
  $("#drawer-evidence").textContent = f.evidence || "无";
  $("#drawer-fix").textContent = f.remediation || "无";
  $("#drawer-id").textContent = f.id || "无";
  $("#drawer-mask").hidden = false;
  $("#drawer").hidden = false;
  requestAnimationFrame(() => $("#drawer").classList.add("open"));
}

function closeDrawer() {
  $("#drawer").classList.remove("open");
  setTimeout(() => {
    $("#drawer").hidden = true;
    $("#drawer-mask").hidden = true;
  }, 240);
}

async function downloadReport(format) {
  if (!state.jobId) return;
  toast("正在生成报告…", 3000);
  try {
    const res = await fetch("/api/report", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ job_id: state.jobId, format }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "生成失败");
    const a = document.createElement("a");
    a.href = data.url;
    a.download = "";
    document.body.appendChild(a);
    a.click();
    a.remove();
    toast("已开始下载");
  } catch (err) {
    toast("生成失败：" + err.message, 3600);
  }
}

$("#scan-btn").addEventListener("click", startScan);
$("#target").addEventListener("keydown", (e) => e.key === "Enter" && startScan());
$("#dl-md").addEventListener("click", () => downloadReport("md"));
$("#dl-docx").addEventListener("click", () => downloadReport("docx"));
$("#drawer-close").addEventListener("click", closeDrawer);
$("#drawer-mask").addEventListener("click", closeDrawer);
document.addEventListener("keydown", (e) => e.key === "Escape" && closeDrawer());

// 演示：?demo=1 自动扫默认靶场；?demo=done 直接展示最近一次结果
const demoMode = new URLSearchParams(location.search).get("demo");
if (demoMode === "1") setTimeout(startScan, 400);
if (demoMode === "done") {
  (async () => {
    try {
      const h = await (await fetch("/api/history")).json();
      const first = (h.items || []).find((i) => i.status === "done");
      if (!first) return;
      const job = await (await fetch(`/api/scan/${first.id}`)).json();
      state.jobId = job.id;
      state.findings = job.findings || [];
      renderResults(job);
    } catch (e) {
      /* ignore */
    }
  })();
}
