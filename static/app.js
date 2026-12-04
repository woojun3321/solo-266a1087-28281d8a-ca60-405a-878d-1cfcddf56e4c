"use strict";

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const familyLabels = { ipv6: "IPv6", ipv4: "IPv4" };
const STORAGE_KEY = "rehearsal.roundIds";
const POLL_MS = 300;

function verdictText(verdict) {
  switch (verdict) {
    case "ipv6": return "IPv6 连接获胜，已发出唯一下载请求";
    case "ipv4": return "IPv4 连接获胜，已发出唯一下载请求";
    case "none": return "总时限内没有可用连接，两路已关闭，本轮未发出下载请求";
    default: return verdict ? `本轮结果：${verdict}` : "尚未运行";
  }
}

function verdictClass(verdict) {
  if (verdict === "ipv6") return "ok";
  if (verdict === "ipv4") return "warn";
  if (verdict === "none") return "bad";
  return "";
}

function statusText(status) {
  if (status === "starting") return "启动中（正在建立本轮独立端点）…";
  if (status === "running") return "试拉进行中…";
  return "已结束";
}

function fmtMs(value) {
  return value === null || value === undefined ? "—" : `${value} ms`;
}

function readForm() {
  const form = $("#round-form");
  const value = (name) => form.elements[name];
  const payload = {
    backup_delay: Number(value("backup_delay").value),
    total_deadline: Number(value("total_deadline").value),
  };
  for (const name of ["ipv6", "ipv4"]) {
    payload[name] = {
      handshake_delay: Number(value(`${name}_handshake_delay`).value) || 0,
      fail_handshake: value(`${name}_fail_handshake`).checked,
      bad_certificate: value(`${name}_bad_certificate`).checked,
      refuse_connections: value(`${name}_refuse_connections`).checked,
    };
  }
  return payload;
}

async function postJson(url, body) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });
  const data = await response.json();
  if (!response.ok || data.ok === false) {
    const error = new Error(data.error || `HTTP ${response.status}`);
    error.busy = Boolean(data.busy);
    error.status = response.status;
    throw error;
  }
  return data;
}

async function getJson(url) {
  const response = await fetch(url);
  const data = await response.json();
  if (!response.ok) {
    const error = new Error(data.error || `HTTP ${response.status}`);
    error.status = response.status;
    throw error;
  }
  return data;
}

// Round ids created by this tab; refreshing the page resumes polling them.
function loadRoundIds() {
  try {
    const raw = sessionStorage.getItem(STORAGE_KEY);
    const ids = raw ? JSON.parse(raw) : [];
    return Array.isArray(ids) ? ids : [];
  } catch {
    return [];
  }
}

function saveRoundIds(ids) {
  try {
    sessionStorage.setItem(STORAGE_KEY, JSON.stringify(ids));
  } catch { /* storage unavailable: polling simply cannot survive a refresh */ }
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function fact(dl, term, value) {
  dl.append(el("dt", null, term), el("dd", null, value));
}

function profileText(profile) {
  const parts = [];
  if (profile.handshake_delay > 0) parts.push(`握手延迟 ${profile.handshake_delay}s`);
  if (profile.fail_handshake) parts.push("握手失败");
  if (profile.bad_certificate) parts.push("坏证书");
  if (profile.refuse_connections) parts.push("拒绝连接");
  return parts.length ? parts.join("，") : "正常";
}

class RoundCard {
  constructor(roundId) {
    this.roundId = roundId;
    this.frozen = false;
    this.failed = false;
    this.element = document.createElement("article");
    this.element.className = "round-card";
    this.element.dataset.roundId = roundId;
  }

  update(view) {
    if (this.frozen) return; // results returned are fixed; late events stay in their own round
    const card = this.element;
    card.innerHTML = "";

    const header = el("div", "round-head");
    header.append(
      el("h3", null, `轮次 ${this.roundId}`),
      el("span", `round-status ${view.status}`, statusText(view.status)),
    );
    card.append(header);

    if (view.error) {
      card.append(el("p", "verdict bad", view.error));
    }

    // Submitted configuration for this round.
    const submitted = el("div", "submitted");
    const submittedDl = el("dl", "facts");
    fact(submittedDl, "候补等待", `${view.submitted.backup_delay} s`);
    fact(submittedDl, "总连接时限", `${view.submitted.total_deadline} s`);
    fact(submittedDl, "IPv6 行为", profileText(view.submitted.profiles.ipv6));
    fact(submittedDl, "IPv4 行为", profileText(view.submitted.profiles.ipv4));
    submitted.append(submittedDl);
    card.append(submitted);

    const endpoints = view.initial_endpoints || view.endpoints || {};
    const dialGrid = el("div", "grid two");
    for (const name of ["ipv6", "ipv4"]) {
      dialGrid.append(this._dialCard(name, view, endpoints[name]));
    }
    card.append(dialGrid);
    card.append(this._requestTable(view));

    if (view.result) {
      const banner = el("div", `verdict ${verdictClass(view.result.verdict)}`);
      banner.textContent = `${verdictText(view.result.verdict)}（用时 ${view.result.duration_ms} ms）`;
      card.append(banner);
      card.append(this._timeline(view.result.timeline || []));
    }

    if (view.status === "finished") {
      card.classList.add("finished");
      this.frozen = true;
    }
  }

  markFailed(message) {
    this.failed = true;
    this.frozen = true;
    this.element.classList.add("finished", "failed");
    const banner = el("p", "verdict bad", message);
    this.element.append(banner);
  }

  _dialCard(name, view, endpoint) {
    const card = el("div", `dial-card dial-${name}`);
    card.append(el("h4", null, `${familyLabels[name]} 拨号`));
    const dl = el("dl", "facts");

    if (endpoint) {
      let portText;
      if (endpoint.listening) {
        portText = `[${endpoint.host}]:${endpoint.port}`;
      } else if (endpoint.profile && endpoint.profile.refuse_connections) {
        portText = `[${endpoint.host}]:未绑定（已拒绝连接，TCP 阶段被拒）`;
      } else {
        portText = `[${endpoint.host}]:${endpoint.port}（未监听${endpoint.bind_error ? `：${endpoint.bind_error}` : ""}）`;
      }
      fact(dl, "本轮实际拨号端口", portText);
    } else {
      fact(dl, "本轮实际拨号端口", "端点未建立");
    }

    const attempt = (view.result?.attempts || []).find((a) => a.family === name);
    if (!attempt) {
      fact(dl, "握手结果", view.status === "finished" ? "未产生拨号记录" : "等待拨号…");
    } else if (!attempt.scheduled) {
      fact(dl, "握手结果", "未拨号");
      if (attempt.detail) fact(dl, "说明", attempt.detail);
    } else {
      fact(dl, "触发", attempt.trigger || "—");
      fact(dl, "TCP 连接", fmtMs(attempt.connect_ms));
      fact(dl, "TLS 握手", fmtMs(attempt.handshake_ms));
      fact(dl, "握手结果", attempt.verdict);
      if (attempt.detail) fact(dl, "说明", attempt.detail);
    }
    for (const certError of attempt?.cert_errors || []) {
      card.append(el("p", "events", `证书错误：${certError}`));
    }
    card.append(dl);
    if (attempt?.verdict === "won") card.classList.add("win");
    return card;
  }

  _requestTable(view) {
    const wrap = el("div");
    wrap.append(el("h4", null, "两端实收的 GET 次数（端点侧计数）"));
    const table = el("table", "requests-table");
    const thead = el("thead");
    const headRow = el("tr");
    for (const title of ["端点", "拨号数", "TCP 连接成功", "握手成功", "握手失败", "实收 GET"]) {
      headRow.append(el("th", null, title));
    }
    thead.append(headRow);
    const tbody = el("tbody");
    const endpoints = view.endpoints || {};
    for (const name of ["ipv6", "ipv4"]) {
      const ep = endpoints[name] || {};
      const row = el("tr");
      row.append(
        el("td", null, familyLabels[name]),
        el("td", "num", String(ep.dials_issued ?? 0)),
        el("td", "num", String(ep.connections_accepted ?? 0)),
        el("td", "num", String(ep.handshakes_ok ?? 0)),
        el("td", "num", String(ep.handshakes_failed ?? 0)),
        el("td", "num requests", String(ep.requests ?? 0)),
      );
      tbody.append(row);
    }
    table.append(thead, tbody);
    wrap.append(table);
    const result = view.result;
    if (result) {
      wrap.append(
        el("p", "hint", `客户端侧：request_sent=${result.request_sent}，响应字节=${result.response_bytes}`)
      );
    }
    return wrap;
  }

  _timeline(entries) {
    const wrap = el("div");
    wrap.append(el("h4", null, "时间线"));
    const ol = el("ol", "timeline");
    for (const entry of entries) {
      ol.append(el("li", null, `${Number(entry.at_ms).toFixed(1).padStart(7, " ")} ms  ${entry.message}`));
    }
    wrap.append(ol);
    return wrap;
  }
}

const runButton = $("#run");
const resetButton = $("#reset");
const statusLine = $("#status");
const capacityLine = $("#capacity");
const roundsContainer = $("#rounds");
const noRoundsHint = $("#no-rounds");

const cards = new Map();
const roundIds = loadRoundIds();

function ensureCard(roundId) {
  let card = cards.get(roundId);
  if (!card) {
    card = new RoundCard(roundId);
    cards.set(roundId, card);
    roundsContainer.append(card.element);
  }
  noRoundsHint.classList.add("hidden");
  return card;
}

function rememberRound(roundId) {
  if (!roundIds.includes(roundId)) roundIds.push(roundId);
  saveRoundIds(roundIds);
}

async function pollRound(roundId) {
  const card = ensureCard(roundId);
  try {
    const data = await getJson(`/rounds/${encodeURIComponent(roundId)}`);
    card.update(data.round);
    // Keep the free/busy indicator fresh alongside the round's own polling.
    renderCapacity();
    if (data.round.status !== "finished") {
      setTimeout(() => pollRound(roundId), POLL_MS);
    }
  } catch (error) {
    if (error.status === 404) {
      card.markFailed("轮次记录已被清理，无法继续查询。");
    } else {
      // Transient error: keep polling rather than freezing the card.
      setTimeout(() => pollRound(roundId), POLL_MS);
    }
  }
}

async function renderCapacity() {
  try {
    const data = await getJson("/state");
    const cap = data.capacity;
    capacityLine.textContent = `并行名额：${cap.active_count}/${cap.max_parallel} 进行中`;
    capacityLine.classList.toggle("full", cap.active_count >= cap.max_parallel);
  } catch { /* leave the previous capacity text in place */ }
}

runButton.addEventListener("click", async () => {
  const payload = readForm();
  runButton.disabled = true;
  statusLine.textContent = "正在提交试拉…";
  try {
    const data = await postJson("/run", payload);
    const roundId = data.round.round_id;
    rememberRound(roundId);
    ensureCard(roundId);
    statusLine.textContent = `轮次 ${roundId} 已启动`;
    pollRound(roundId);
    renderCapacity();
  } catch (error) {
    if (error.busy) {
      statusLine.textContent = `忙碌：${error.message}（名额释放后可立即再试）`;
    } else {
      statusLine.textContent = `试拉失败：${error.message}`;
    }
  } finally {
    runButton.disabled = false;
  }
});

resetButton.addEventListener("click", async () => {
  resetButton.disabled = true;
  try {
    const data = await postJson("/reset", {});
    statusLine.textContent = `已清理 ${data.removed_finished_rounds} 个已结束轮次的服务端记录`;
    roundIds.length = 0;
    saveRoundIds(roundIds);
    cards.clear();
    roundsContainer.innerHTML = "";
    noRoundsHint.classList.remove("hidden");
    renderCapacity();
  } catch (error) {
    statusLine.textContent = `清理失败：${error.message}`;
  } finally {
    resetButton.disabled = false;
  }
});

// Resume polling rounds this tab already started (e.g. after a refresh).
for (const roundId of roundIds) {
  ensureCard(roundId);
  pollRound(roundId);
}
renderCapacity();
setInterval(renderCapacity, 1000);
