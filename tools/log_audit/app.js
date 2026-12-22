"use strict";

const $ = id => document.getElementById(id);

function hostTime(value = Date.now()) {
  if (!data?.time_zone) return null;
  const instant = new Date(value);
  const zone = data.time_zone;
  if (/^[+-]\d{2}:\d{2}$/.test(zone)) {
    const offset = (Number(zone.slice(1, 3)) * 60 + Number(zone.slice(4))) * (zone[0] === "-" ? -1 : 1);
    return new Date(instant.getTime() + offset * 60000).toISOString().slice(0, -1);
  }
  let parts;
  try {
    parts = Object.fromEntries(new Intl.DateTimeFormat("en-CA", {
      timeZone: zone, year: "numeric", month: "2-digit", day: "2-digit",
      hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23"
    }).formatToParts(instant).map(part => [part.type, part.value]));
  } catch { return null; }
  return `${parts.year}-${parts.month}-${parts.day}T${parts.hour}:${parts.minute}:${parts.second}.${String(instant.getUTCMilliseconds()).padStart(3, "0")}`;
}

const FLAGS = {
  failed: ["工具失败", "error"], limited: ["部分取得", "warn"], has_more: ["仍有分页", "info"],
  unknown: ["缺少有效状态", "warn"], empty_result: ["空回执", "error"],
  missing_result: ["缺少回执", "error"], duplicate_result: ["重复回执", "error"],
  duplicate_call: ["调用 ID 重复或为空", "error"], orphan_result: ["孤立回执", "error"],
  invalid_arguments: ["参数 JSON 无效", "error"], length: ["模型回复截断", "warn"],
  no_request: ["缺少请求", "warn"], no_response: ["未记录回复", "warn"],
  duplicate_request: ["请求调用号重复", "error"], duplicate_response: ["回复调用号重复", "error"],
  no_reasoning: ["未记录思考文本", "info"], parse_error: ["解析错误", "error"]
};
const KINDS = {llm_response: "模型回复", llm_request: "模型请求", llm_input: "初始输入",
  user_message: "人工消息", user_question: "向用户提问", user_answer: "用户回答",
  interrupt: "人工打断", script_approval: "脚本审批", review_finished: "结束审阅",
  disposal_plan_proposed: "处置方案提交", disposal_plan_withdrawn: "处置方案撤下",
  disposal_plan_approved: "处置方案批准", disposal_step: "处置步骤结果", parse_error: "解析错误"};
const REVIEW = {pending: "待审", approved: "通过", followup: "需跟进"};
const TASK_STATUS = {running: "进行中", completed: "已完成", failed: "失败", cancelled: "已取消", awaiting_user: "等待回复"};
let data, byId, selectedTask = null, selectedId = null, page = 0, filtered = [], modalText = "", modalMarkdown = false;
let reviews = new Map();
const PAGE_SIZE = 40;
const snapshot = $("snapshot");
const markdown = window.markdownit({html: false, linkify: false, typographer: false});
markdown.validateLink = url => /^(https?:\/\/|mailto:)/i.test(url);
markdown.renderer.rules.image = (tokens, index) => markdown.utils.escapeHtml(`[图片：${tokens[index].content}]`);
const renderLink = markdown.renderer.rules.link_open || ((tokens, index, options, env, renderer) => renderer.renderToken(tokens, index, options));
markdown.renderer.rules.link_open = (tokens, index, options, env, renderer) => {
  tokens[index].attrSet("target", "_blank");
  tokens[index].attrSet("rel", "noopener noreferrer");
  return renderLink(tokens, index, options, env, renderer);
};
// Use classes for table alignment so the local server's CSP needs no inline styles.
for (const tag of ["th_open", "td_open"]) {
  markdown.renderer.rules[tag] = (tokens, index, options, env, renderer) => {
    const token = tokens[index], alignment = token.attrGet("style");
    if (alignment) {
      token.attrs = token.attrs.filter(([name]) => name !== "style");
      token.attrSet("class", alignment.replace("text-align:", "align-"));
    }
    return renderer.renderToken(tokens, index, options);
  };
}

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = String(text);
  return node;
}
function button(text, handler, cls = "") {
  const node = el("button", cls, text);
  node.addEventListener("click", handler);
  return node;
}
function notice(text) { $("notice").textContent = text; $("notice").hidden = !text; }
function pretty(value) { return typeof value === "string" ? value : JSON.stringify(value, null, 2); }
function sourceLabel(event) { return `${event.file.split(/[\\/]/).pop()}:${event.line}`; }
function toolLabel(tools) {
  const counts = new Map();
  for (const tool of tools) counts.set(tool.name, (counts.get(tool.name) || 0) + 1);
  return [...counts].map(([name, count]) => `${name}${count > 1 ? ` × ${count}` : ""}`).join(" · ");
}
function elapsed(seconds) { return seconds < 60 ? `${seconds} 秒` : `${Math.floor(seconds / 60)} 分 ${Math.round(seconds % 60)} 秒`; }
function taskStatus(task) { return TASK_STATUS[task.status] || task.status || "未记录状态"; }
function setWorkspaceView(view) {
  document.body.dataset.view = view;
  $("view-events").setAttribute("aria-pressed", String(view === "events"));
  $("view-detail").setAttribute("aria-pressed", String(view === "detail"));
  updateDetailNavigation();
}
function previewText(text) {
  const node = el("div"); node.innerHTML = markdown.render(String(text).slice(0, 2500));
  const fallback = node.textContent;
  for (const heading of node.querySelectorAll("h1,h2,h3,h4,h5,h6")) heading.remove();
  return (node.textContent.trim() || fallback).replace(/\s+/g, " ").trim().slice(0, 260);
}
function turnResponses(event) {
  return event.record.event === "llm_response" ? [event] : (event.response_ids || []).map(id => byId.get(id));
}
function eventTools(event) { return turnResponses(event).flatMap(response => response.tools || []); }
function eventFlags(event) { return [...new Set([...event.flags, ...turnResponses(event).flatMap(response => response.flags)])]; }
function attentive(event) { return eventFlags(event).some(flag => flag !== "no_reasoning"); }
function contextEvents(event) {
  const request = event.record.event === "llm_request" ? event : byId.get(event.request_id);
  return (request?.context_ids || []).map(id => byId.get(id));
}
function reviewKey(event) {
  const linked = event.record.event === "llm_request" ? [...turnResponses(event), ...contextEvents(event)].map(e => e.fingerprint).join(":") : "";
  return `investigator-audit:${data.source}:${event.id}:${event.fingerprint}${linked ? `:${linked}` : ""}`;
}
function review(event) { return reviews.get(event.id) || {status: "pending", note: ""}; }
function saveReview(event, value, statusNode) {
  reviews.set(event.id, value);
  try {
    localStorage.setItem(reviewKey(event), JSON.stringify(value));
    statusNode.textContent = "已保存到当前浏览器";
  } catch (_) {
    statusNode.textContent = "本地保存失败，当前标记仅保留在页面内存中；请导出审计记录。";
    notice("浏览器未允许本地保存。关闭页面前请导出审计记录。");
  }
}
function highlighted(text, tag = "pre", cls = "text", query = $("search").value.trim()) {
  const node = el(tag, cls);
  appendHighlighted(node, String(text ?? ""), query);
  return node;
}
function appendHighlighted(node, text, query = $("search").value.trim()) {
  if (!query) { node.append(document.createTextNode(text)); return; }
  let offset = 0, hit, lower = text.toLowerCase(), needle = query.toLowerCase();
  // Literal substring matching; user input is never interpreted as markup or a regexp.
  while ((hit = lower.indexOf(needle, offset)) !== -1) {
    node.append(document.createTextNode(text.slice(offset, hit)), el("mark", "", text.slice(hit, hit + query.length)));
    offset = hit + query.length;
    if (node.childNodes.length > 2000) break;
  }
  node.append(document.createTextNode(text.slice(offset)));
}
function markdownContent(text) {
  const node = el("div", "markdown");
  // Only markdown-it's generated markup enters HTML; raw HTML is disabled above.
  node.innerHTML = markdown.render(String(text ?? ""));
  if ($("search").value.trim()) {
    const walker = document.createTreeWalker(node, NodeFilter.SHOW_TEXT), texts = [];
    while (walker.nextNode()) texts.push(walker.currentNode);
    for (const textNode of texts) {
      const fragment = document.createDocumentFragment();
      appendHighlighted(fragment, textNode.textContent);
      textNode.replaceWith(fragment);
    }
  }
  for (const table of node.querySelectorAll("table")) {
    const wrapper = el("div", "table-wrap");
    table.replaceWith(wrapper); wrapper.append(table);
  }
  return node;
}
function markdownView(text) {
  const root = el("div", "markdown-view"), body = el("div");
  let raw = false;
  const toggle = button("查看原文", event => {
    event.stopPropagation();
    raw = !raw;
    toggle.textContent = raw ? "查看 Markdown" : "查看原文";
    toggle.setAttribute("aria-pressed", String(raw));
    body.replaceChildren(raw ? highlighted(text) : markdownContent(text));
  }, "small-button markdown-toggle");
  toggle.setAttribute("aria-pressed", "false");
  body.append(markdownContent(text)); root.append(toggle, body);
  return root;
}
function badges(flags) {
  const node = el("div", "badges");
  for (const flag of flags) {
    const [label, cls] = FLAGS[flag] || [flag, ""];
    node.append(el("span", `badge ${cls}`, label));
  }
  return node;
}
function section(title, content, open = true) {
  const node = el("details", "section"); node.open = open;
  const summary = el("summary", "", title); node.append(summary);
  if (content?.classList?.contains("markdown-view")) summary.append(content.querySelector(".markdown-toggle"));
  const body = el("div", "section-body");
  body.append(typeof content === "string" ? highlighted(content) : content);
  node.append(body);
  return node;
}
function scopeEvents() { return data.events.filter(e => selectedTask === null || e.task_id === selectedTask); }
function taskLabel(task) { return `任务 ${task.task_id} · ${task.task_description || (task.phase === "disposal" ? "处置" : "通用调查")}`; }
function drawTasks() {
  const root = $("tasks"); root.replaceChildren();
  const all = button("全部任务", () => selectTask(null), `task ${selectedTask === null ? "selected" : ""}`);
  root.append(all);
  const ordered = [], visited = new Set();
  function appendTask(task, depth) {
    if (visited.has(task.task_id)) return;
    visited.add(task.task_id); ordered.push([task, depth]);
    for (const child of data.tasks.filter(t => t.parent_task_id === task.task_id)) appendTask(child, depth + 1);
  }
  for (const task of data.tasks.filter(t => !data.tasks.some(p => p.task_id === t.parent_task_id))) appendTask(task, 0);
  for (const task of data.tasks) appendTask(task, 0);
  for (const [task, depth] of ordered) {
    const node = button("", () => selectTask(task.task_id), `task ${depth ? "child " : ""}${selectedTask === task.task_id ? "selected" : ""}`);
    const meta = el("span", "task-meta", taskStatus(task));
    meta.title = task.status || "";
    node.append(el("span", "task-title", taskLabel(task)), meta,
      el("span", "task-meta", `${task.response_count} 次回复 · ${task.tool_count} 次调用`));
    if (task.parent_task_id != null) node.append(el("span", "task-meta", `父任务 ${task.parent_task_id}`));
    root.append(node);
  }
  $("task-count").textContent = data.tasks.length;
  $("task-select").replaceChildren(new Option("全部任务", ""), ...ordered.map(([task, depth]) => new Option(`${depth ? "　" : ""}${taskLabel(task)}`, String(task.task_id))));
  $("task-select").value = selectedTask === null ? "" : String(selectedTask);
}
function drawMetrics() {
  const events = scopeEvents(), responses = events.filter(e => e.record.event === "llm_response");
  const tools = responses.flatMap(e => e.tools || []);
  const values = [[events.length, "记录事件"], [responses.length, "模型回复"], [tools.length, "工具调用"],
    [events.filter(e => e.flags.some(flag => flag !== "no_reasoning")).length, "有审计提示的事件"],
    [responses.reduce((sum, e) => sum + (e.record.data.input_tokens || 0), 0).toLocaleString(), "累计输入 tokens"]];
  $("metrics").replaceChildren(...values.map(([value, name]) => {
    const node = el("div", `metric${name === "有审计提示的事件" && value ? " attention" : ""}`);
    node.append(el("span", "", name), el("strong", "", value)); return node;
  }));
  $("run-summary").textContent = `${events.length} 条记录 · ${values[3][0]} 项提示`;
}
function selectTask(id) {
  selectedTask = id; selectedId = null; page = 0;
  drawTasks(); drawMetrics(); drawEvents();
  const task = data.tasks.find(t => t.task_id === id);
  $("detail").replaceChildren(el("div", "empty", "选择一条记录，对照分析文本、调用参数与实际回执。"));
  if (task) {
    const meta = el("p", "meta", `${task.started_at || ""}　${taskStatus(task)}`); meta.title = task.status || "";
    $("detail").replaceChildren(el("h1", "detail-title", taskLabel(task)), meta);
    if (task.report) {
      const report = section("任务报告（任务图快照）", markdownView(pretty(task.report)));
      report.classList.add("report-section"); $("detail").append(report);
    }
    $("detail").append(backgroundView(task));
  }
  $("detail").closest(".detail-panel").scrollTop = 0;
}
function selectEvent(event) {
  selectedId = event.id; drawEvents(); drawDetail(event);
  $("detail").closest(".detail-panel").scrollTop = 0;
  setWorkspaceView("detail");
}
function eventTitle(event) {
  const d = event.record.data;
  if (event.record.event === "llm_response") return toolLabel(eventTools(event)) || "模型正文回复";
  if (event.record.event === "llm_request") return toolLabel(eventTools(event)) || `${d.purpose || "chat"} · ${d.parameters?.model || "未记录模型"}`;
  if (event.record.event === "llm_input") return `${d.role || ""} 输入`;
  return KINDS[event.record.event] || event.record.event;
}
function drawEvents() {
  const query = $("search").value.trim().toLowerCase(), kind = $("kind").value;
  const flag = $("flag").value, tool = $("tool").value, state = $("review-filter").value;
  filtered = scopeEvents().filter(e => {
    if (kind === "llm_turn") {
      if (e.record.event !== "llm_request" && !(e.record.event === "llm_response" && !e.request_id)) return false;
    } else if (kind === "human" ? !["user_message", "user_question", "user_answer", "interrupt", "script_approval", "disposal_plan_approved", "review_finished"].includes(e.record.event) : kind !== "all" && e.record.event !== kind) return false;
    if (query && !e.search.includes(query)) return false;
    if (flag === "attention" ? !attentive(e) : flag && !eventFlags(e).includes(flag)) return false;
    if (tool && !eventTools(e).some(t => t.name === tool)) return false;
    return !state || review(e).status === state;
  });
  const pages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  page = Math.min(page, pages - 1);
  $("event-count").textContent = `${filtered.length} 条`;
  $("page").textContent = `${page + 1} / ${pages}`;
  $("prev").disabled = page === 0; $("next").disabled = page === pages - 1;
  const list = $("events"); list.replaceChildren();
  if (!filtered.length) list.append(el("div", "empty", "没有匹配记录。可切换“全部事件”或调整筛选条件。"));
  for (const event of filtered.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE)) {
    const node = button("", () => selectEvent(event), `event ${selectedId === event.id ? "selected" : ""}`);
    const top = el("div", "event-top");
    top.append(el("span", "", `任务 ${event.task_id} · ${KINDS[event.record.event] || event.record.event}`),
      el("span", "", event.record.data.llm_call_number ? `调用 #${event.record.data.llm_call_number}` : `行 ${event.line}`));
    node.append(top, el("span", "event-title", eventTitle(event)));
    const d = turnResponses(event)[0]?.record.data || event.record.data;
    event.previewText ??= previewText(d.reasoning || d.content || d.error || event.record.time || "");
    node.append(el("span", "preview", event.previewText));
    const response = turnResponses(event)[0], stats = [];
    if (event.record.time) stats.push(event.record.time.replace(/^.*T/, "").replace(/Z$/, " UTC"));
    if (eventTools(event).length) stats.push(`${eventTools(event).length} 次调用`);
    if (response?.elapsed_seconds !== undefined) stats.push(elapsed(response.elapsed_seconds));
    if (d.input_tokens !== undefined) stats.push(`${d.input_tokens.toLocaleString()} 输入 tokens`);
    node.append(el("span", "event-stats", stats.join(" · ")));
    node.append(badges(eventFlags(event)));
    const mark = review(event);
    if (mark.status !== "pending" || mark.note) node.append(el("span", `badge ${mark.status === "approved" ? "ok" : "warn"}`, REVIEW[mark.status] + (mark.note ? " · 有备注" : "")));
    list.append(node);
  }
}
function showModal(title, text, renderMarkdown = false) {
  $("modal-title").textContent = title; $("modal-search").value = "";
  $("modal-search").hidden = false; $("modal-count").hidden = false;
  modalText = text; modalMarkdown = renderMarkdown; filterModal(); $("modal").showModal();
}
function showTableModal(title, content) {
  $("modal-title").textContent = title;
  $("modal-search").hidden = true; $("modal-count").hidden = true;
  $("modal-content").replaceChildren(content);
  $("modal").showModal();
}
function filterModal() {
  const query = $("modal-search").value.toLowerCase();
  const lines = modalText.split("\n"), matches = query ? lines.filter(l => l.toLowerCase().includes(query)) : lines;
  $("modal-count").textContent = `${matches.length} / ${lines.length} 行`;
  $("modal-content").replaceChildren(modalMarkdown && !query ? markdownView(modalText) : highlighted(matches.join("\n")));
}
function valueView(value, depth = 0) {
  if (value === null || typeof value !== "object" || depth > 20) {
    return highlighted(typeof value === "string" ? (value || '""') : pretty(value), "pre", "field-value text");
  }
  const entries = Object.entries(value);
  if (!entries.length) return el("span", "muted", Array.isArray(value) ? "[]" : "{}");
  if (Array.isArray(value) && value.every(row => row && typeof row === "object" && !Array.isArray(row))) {
    const headers = [...new Set(value.flatMap(row => Object.keys(row)))];
    if (headers.length) return dataTable({headers, rows: value.map(row => headers.map(key => Object.hasOwn(row, key) ? row[key] : undefined)), format: "JSON"});
  }
  const fields = el("dl", "parsed-fields");
  for (const [key, item] of entries) {
    const term = highlighted(Array.isArray(value) ? `第 ${Number(key) + 1} 项` : key, "dt", "");
    const cell = el("dd"); cell.append(valueView(item, depth + 1)); fields.append(term, cell);
  }
  return fields;
}
function parsedTable(block) {
  return dataTable({...block, format: "TSV"});
}
function dataTable(block, enlarged = false, initial = {}) {
  const root = el("div", "data-table"), toolbar = el("div", "table-toolbar");
  const label = el("label", "table-search", "搜索表格"), input = el("input");
  input.type = "search"; input.placeholder = "筛选全部行…"; input.value = initial.query || ""; label.append(input);
  const count = el("span", "muted table-count"); count.setAttribute("aria-live", "polite");
  const wrap = button("自动换行", () => {
    const wrapped = root.classList.toggle("wrap-cells");
    wrap.setAttribute("aria-pressed", String(wrapped));
  }, "small-button");
  root.classList.toggle("wrap-cells", !!initial.wrap);
  wrap.setAttribute("aria-pressed", String(!!initial.wrap));
  toolbar.append(label, wrap);
  if (!enlarged) toolbar.append(button("放大查看", () => showTableModal(`${block.format} 表格 · ${block.rows.length} 行`, dataTable(block, true,
    {query: input.value, wrap: root.classList.contains("wrap-cells"), page: tablePage})), "small-button"));
  const scroller = el("div", "table-wrap"), table = el("table", "records-table");
  scroller.tabIndex = 0; scroller.setAttribute("role", "region"); scroller.setAttribute("aria-label", `${block.format} 数据表格`);
  const head = el("thead"), hr = el("tr"), numberHeading = el("th", "row-number", "原始行");
  numberHeading.scope = "col"; hr.append(numberHeading);
  // Extra TSV cells receive a visible header without modifying the source rows.
  const columnCount = block.rows.reduce((max, row) => Math.max(max, row.length), block.headers.length);
  for (let i = 0; i < columnCount; i++) {
    const th = highlighted(i < block.headers.length ? block.headers[i] : `额外列 ${i - block.headers.length + 1}`, "th", "");
    th.scope = "col"; hr.append(th);
  }
  head.append(hr); table.append(head);
  const body = el("tbody"); table.append(body); scroller.append(table);
  const footer = el("div", "table-pagination"), position = el("span", "muted");
  const previous = button("上一页", () => { tablePage--; draw(); }, "small-button");
  const next = button("下一页", () => { tablePage++; draw(); }, "small-button");
  footer.append(count, previous, position, next);
  root.append(el("p", "table-caption", `${block.format} · ${block.rows.length.toLocaleString()} 行 · ${block.headers.length} 列`), toolbar);
  if (block.ragged_rows?.length) root.append(el("p", "hint", `原始第 ${block.ragged_rows.join("、")} 行列数与表头不一致，已保留实际单元格。`));
  root.append(scroller, footer);
  let tablePage = initial.page || 0;
  const size = 100, cellText = value => value === undefined ? "（缺失）" : (pretty(value) || '""');
  // Keep original row indices through filtering and pagination for evidence references.
  const indexed = block.rows.map((cells, index) => ({cells, index, search: cells.map(cellText).join("\t").toLowerCase()}));
  function draw() {
    const query = input.value.trim(), matching = query ? indexed.filter(row => row.search.includes(query.toLowerCase())) : indexed;
    const pages = Math.max(1, Math.ceil(matching.length / size));
    tablePage = Math.max(0, Math.min(tablePage, pages - 1));
    const start = tablePage * size, shown = matching.slice(start, start + size);
    body.replaceChildren();
    for (const row of shown) {
      const tr = el("tr", row.cells.length === block.headers.length ? "" : "ragged-row");
      const number = el("th", "row-number", row.index + 1); number.scope = "row"; tr.append(number);
      for (let i = 0; i < columnCount; i++) {
        const value = row.cells[i], cell = el("td", value === undefined ? "missing-cell" : "");
        cell.append(highlighted(cellText(value), "span", "cell-text", query || $("search").value.trim())); tr.append(cell);
      }
      body.append(tr);
    }
    if (!shown.length) {
      const empty = el("td", "empty", query ? "没有匹配的行" : "此表没有数据行");
      empty.colSpan = columnCount + 1; const tr = el("tr"); tr.append(empty); body.append(tr);
    }
    count.textContent = `${matching.length ? `${start + 1}–${start + shown.length}` : "0"} / ${matching.length.toLocaleString()} 行${query ? `（共 ${block.rows.length.toLocaleString()} 行）` : ""}`;
    position.textContent = `${tablePage + 1} / ${pages}`;
    previous.disabled = tablePage === 0; next.disabled = tablePage === pages - 1;
    scroller.scrollTop = 0;
  }
  input.addEventListener("input", () => { tablePage = 0; draw(); });
  draw();
  return root;
}
function treeView(nodes, depth = 0) {
  const list = el("ul", "parsed-tree");
  const query = $("search").value.trim().toLowerCase();
  function matches(node) { return node.text.toLowerCase().includes(query) || node.children.some(matches); }
  for (const [index, node] of nodes.entries()) {
    const item = el("li");
    if (node.children.length) {
      const detail = el("details"), summary = el("summary");
      detail.open = (depth === 0 && index === 0) || !!(query && matches(node));
      summary.append(highlighted(node.text, "span", "text"), el("span", "tree-count", `${node.children.length} 个子项`));
      detail.append(summary, treeView(node.children, depth + 1)); item.append(detail);
    } else item.append(highlighted(node.text, "span", "text"));
    list.append(item);
  }
  if (depth > 0 || !nodes.some(node => node.children.length)) return list;
  const wrapper = el("div", "tree-view"), toolbar = el("div", "tree-toolbar");
  toolbar.append(el("span", "muted", `${nodes.length} 个顶层项`));
  for (const [label, open] of [["展开层级", true], ["收起层级", false]]) toolbar.append(button(label, () => {
    for (const detail of list.querySelectorAll("details")) detail.open = open;
  }, "small-button"));
  wrapper.append(toolbar, list); return wrapper;
}
function blocksView(blocks) {
  const root = el("div", "parsed-blocks");
  for (const block of blocks) {
    if (block.type === "heading") root.append(highlighted(block.text, "h4", "receipt-heading"));
    else if (block.type === "fields") {
      const fields = el("dl", "parsed-fields");
      for (const entry of block.entries) {
        const cell = el("dd"); cell.append(highlighted(entry.value || "（空）", "pre", "field-value text"));
        fields.append(highlighted(entry.name, "dt", ""), cell);
      }
      root.append(fields);
    } else if (block.type === "table") root.append(parsedTable(block));
    else if (block.type === "json") root.append(valueView(block.value));
    else if (block.type === "tree") root.append(treeView(block.nodes));
    else if (block.type === "container") {
      const container = el("div", "receipt-block");
      if (block.unclosed) container.append(el("p", "hint", "此内容围栏未闭合，展示已收到的内容。"));
      container.append(blocksView(block.blocks)); root.append(container);
    } else root.append(highlighted(block.text));
  }
  return root;
}
function receipt(result) {
  const root = el("div", "parsed-receipt"), parsed = result.parsed;
  root.append(el("h3", "", `回执 · ${result.tool_call_id || "无 ID"}`));
  const tags = el("div", "badges"), status = result.status === "ok" ? ["取得成功", "ok"] : (FLAGS[result.status] || [result.status, "warn"]);
  tags.append(el("span", `badge ${status[1]}`, `${result.status} · ${status[0]}`));
  if (result.has_more) tags.append(el("span", "badge info", "仍有分页"));
  root.append(tags);
  if (parsed.details) {
    const details = el("div", "receipt-details");
    details.append(el("h4", "", "缺口 / 执行说明"), highlighted(parsed.details)); root.append(details);
  }
  root.append(blocksView(parsed.blocks));
  if (!result.content.trim()) root.append(el("p", "hint", "空回执"));
  root.append(section("完整回执原文", result.content || "（空回执）", false));
  return root;
}
function responseView(response) {
  const root = el("div", "response-view"), d = response.record.data;
  const meta = el("p", "meta response-meta", `回复归档：${response.record.time} · ${sourceLabel(response)}`);
  meta.title = `${response.file}:${response.line}`; root.append(meta);
  const stats = el("div", "response-stats");
  for (const [label, value] of [["请求至归档（含工具）", response.elapsed_seconds === undefined ? "未记录" : elapsed(response.elapsed_seconds)],
    ["输入 tokens", d.input_tokens === undefined ? "未记录" : d.input_tokens.toLocaleString()],
    ["工具 / 回执", `${response.tools?.length || 0} / ${d.tool_results?.length || 0}`], ["结束原因", d.finish_reason || "未记录"]]) {
    const item = el("div"); item.append(el("span", "", label), el("strong", "", value)); stats.append(item);
  }
  root.append(stats);
  const analysis = section("模型分析 / 思考", markdownView(d.reasoning || "此条回复没有记录非空思考文本。"));
  analysis.classList.add("analysis-section"); root.append(analysis);
  if (d.content) { const content = section("模型正文", markdownView(d.content)); content.classList.add("content-section"); root.append(content); }
  const tools = response.tools || [];
  const toolArea = el("div", "tools-area"), toolbar = el("div", "tools-toolbar");
  toolbar.append(el("h3", "turn-summary", `${tools.length} 次工具调用 · ${d.tool_results?.length || 0} 份回执`));
  if (tools.length) {
    for (const [label, open] of [["全部展开", true], ["全部收起", false]]) toolbar.append(button(label, () => {
      for (const card of toolArea.querySelectorAll("details.tool-card")) card.open = open;
    }, "small-button"));
  }
  toolArea.append(toolbar); root.append(toolArea);
  const query = $("search").value.trim().toLowerCase();
  for (const [index, tool] of tools.entries()) {
    const card = el("details", "tool-card"), head = el("summary", "tool-head"), body = el("div", "tool-body");
    const flags = [...new Set([...tool.flags, ...tool.results.flatMap(result => [
      ...(result.status !== "ok" ? [result.status] : []), ...(result.has_more ? ["has_more"] : [])])])];
    card.open = index === 0 || flags.length > 0 || !!(query && [tool.name, tool.arguments, ...tool.results.map(r => r.content)].join("\n").toLowerCase().includes(query));
    const title = el("span", "tool-summary-title");
    title.append(el("strong", "", `${index + 1}. ${tool.name}`), el("span", "muted", `${tool.results.length} 份回执`));
    head.append(title);
    const preview = el("span", "tool-preview", tool.arguments.replace(/\s+/g, " ").slice(0, 180)); preview.title = tool.id;
    head.append(preview, badges(flags));
    body.append(el("p", "meta", `调用 ID：${tool.id || "（空）"}`));
    body.append(el("h3", "", "调用参数"), "parsed_arguments" in tool ? valueView(tool.parsed_arguments) : highlighted(tool.arguments));
    body.append(section("参数原文", tool.arguments, false));
    if (!tool.results.length) body.append(el("p", "hint", "没有匹配的工具回执。核对中断、归档与系统日志。"));
    for (const result of tool.results) body.append(receipt(result));
    card.append(head, body); toolArea.append(card);
  }
  for (const result of response.orphan_results || []) {
    const orphan = el("div", "tool-card"), body = el("div", "tool-body");
    body.append(el("p", "hint", "孤立回执：当前回复中没有对应调用。"), receipt(result)); orphan.append(body); toolArea.append(orphan);
  }
  root.append(section("回复原始事件 · JSONL", response.raw, false));
  return root;
}
function backgroundView(task, event = null) {
  const root = el("div", "task-background");
  if (task) root.append(valueView({"任务描述": task.task_description || "未记录任务描述", "阶段": task.phase || "未记录",
    "父任务": task.parent_task_id ?? "顶层任务", "任务状态（任务图快照）": task.status || "未记录"}));
  const inputs = event ? contextEvents(event) : (task?.input_ids || []).map(id => byId.get(id));
  if (!inputs.some(input => input.record.data.role !== "system")) root.append(el("p", "hint", "未找到此范围内已记录的用户背景或补充消息。"));
  root.append(el("p", "muted", event ? `本次请求之前共记录 ${inputs.length} 条输入。主线日志仅保留已记录的输入增量，完整请求历史未归档。` : `此任务全程共记录 ${inputs.length} 条输入；选择具体请求可查看请求前的背景。`));
  for (const input of inputs) {
    const d = input.record.data, role = d.role || "user", content = el("div");
    content.append(el("p", "meta", `${input.record.time} · ${input.file}:${input.line}`));
    const parts = input.input_sections || [];
    if (role === "system") content.append(markdownView(d.content || "（空输入）"));
    else if (parts.length) {
      for (const part of parts) content.append(section(part.title, markdownView(part.content),
        parts.length === 1 || input.record.event === "user_message" || /^(task|任务|任务要求|任务目标)$/i.test(part.title)));
    } else content.append(markdownView(pretty(d.content ?? d)));
    root.append(section(`${input.record.event === "user_message" ? "人工补充" : "任务输入"} · ${role}`, content, role !== "system"));
  }
  if (event) {
    const request = event.record.event === "llm_request" ? event : byId.get(event.request_id);
    if (request?.record.data.messages) root.append(section("此摘要请求实际发送的 messages", valueView(request.record.data.messages), false));
  }
  const background = section(`任务背景 · ${inputs.length} 条已记录输入`, root, !event);
  background.classList.add("background-section"); return background;
}
function drawDetail(event) {
  const root = $("detail"); root.replaceChildren();
  const d = event.record.data, request = event.record.event === "llm_request" ? event : byId.get(event.request_id);
  const source = el("div", "meta", `任务 ${event.task_id} · ${event.record.time || "时间不可用"} · ${sourceLabel(event)}`);
  source.title = `${event.file}:${event.line}`;
  root.append(el("h1", "detail-title", eventTitle(event)), source);
  if (request) source.append(document.createTextNode(` · 请求 #${request.record.data.llm_call_number} · ${request.record.data.parameters?.model || "未记录模型"}`));
  root.append(badges(eventFlags(event)));
  const actions = el("div", "detail-actions"), position = filtered.indexOf(event);
  for (const [label, offset] of [["上一条", -1], ["下一条", 1]]) {
    const btn = button(label, () => {
      const next = filtered[position + offset]; page = Math.floor((position + offset) / PAGE_SIZE); selectEvent(next);
    });
    btn.disabled = position < 0 || !filtered[position + offset]; actions.append(btn);
  }
  const task = data.tasks.find(t => t.task_id === event.task_id);
  if (task?.report) actions.append(button("查看任务报告", () => showModal(taskLabel(task), pretty(task.report), true)));
  root.append(actions);
  const navigation = el("nav", "detail-nav"); navigation.setAttribute("aria-label", "详情导航");
  const destinations = [["分析与正文", ".response-view"], ["工具与回执", ".tools-area"], ["任务背景", ".background-section"], ["审核记录", ".review-section"]];
  for (const [label, selector] of destinations) {
    if (!["llm_request", "llm_response"].includes(event.record.event) && selector !== ".review-section") continue;
    const jump = button(label, () => {
      const target = root.querySelector(selector); if (!target) return;
      if (target.tagName === "DETAILS") target.open = true;
      const pane = root.closest(".detail-panel");
      target.tabIndex = -1; target.focus({preventScroll: true});
      pane.scrollTop += target.getBoundingClientRect().top - pane.getBoundingClientRect().top - navigation.offsetHeight - 12;
      updateDetailNavigation();
    }, "small-button");
    jump.dataset.target = selector; navigation.append(jump);
  }
  root.append(navigation);

  const box = el("div", "review-box"), stateLabel = el("label", "", "人工审核标记"), state = el("select");
  for (const [value, label] of Object.entries(REVIEW)) { const opt = el("option", "", label); opt.value = value; state.append(opt); }
  const noteLabel = el("label", "", "审计备注"), note = el("textarea");
  note.placeholder = "例如：结论引用了哪条证据？是否忽略了缺口、分页或失败回执？";
  state.value = review(event).status; note.value = review(event).note;
  const saved = el("p", "muted", "标记保存在当前浏览器，可导出为 JSON。");
  function save() {
    saveReview(event, {status: state.value, note: note.value, updated_at: hostTime()}, saved);
    reviewSection.querySelector("summary").textContent = `人工审核 · ${REVIEW[state.value]}${note.value ? " · 有备注" : ""}`;
    drawEvents();
  }
  state.addEventListener("change", save); note.addEventListener("input", save);
  stateLabel.append(state); noteLabel.append(note); box.append(stateLabel, noteLabel, saved);
  const reviewSection = section(`人工审核 · ${REVIEW[review(event).status]}${review(event).note ? " · 有备注" : ""}`, box, review(event).status !== "pending" || !!review(event).note);
  reviewSection.classList.add("review-section");

  if (["llm_request", "llm_response"].includes(event.record.event)) {
    const responses = turnResponses(event);
    for (const response of responses) root.append(responseView(response));
    if (!responses.length) root.append(el("p", "hint", "尚无可唯一关联的回复。请核对重复调用号、系统日志或刷新查看。"));
    if (request) {
      const content = el("div"); content.append(el("p", "meta", `${request.file}:${request.line} · ${request.record.time}`));
      content.append(highlighted(pretty(request.record.data)));
      if (!request.record.data.messages) content.append(el("p", "hint", "主线请求未归档完整历史消息。请查看初始输入、人工消息及此前轮次，核对日志中已有的上下文。"));
      if (request.record.data.footer) root.append(section("本轮处置方案与执行进度 · footer", markdownView(request.record.data.footer)));
      root.append(section("请求配置与可用工具声明", content, false));
    }
  } else if (["llm_input", "user_message"].includes(event.record.event) && typeof d.content === "string") {
    root.append(section(KINDS[event.record.event], markdownView(d.content)));
  } else root.append(section(KINDS[event.record.event] || event.record.event, pretty(d)));
  if (["llm_request", "llm_response"].includes(event.record.event)) root.append(backgroundView(task, event));
  root.append(reviewSection, section("原始事件 · JSONL", event.raw, false));
  updateDetailNavigation();
}
function updateDetailNavigation() {
  const pane = $("detail").closest(".detail-panel"), links = [...$("detail").querySelectorAll(".detail-nav button")];
  const nav = $("detail").querySelector(".detail-nav"); if (!nav) return;
  let active = null;
  const edge = pane.getBoundingClientRect().top + nav.offsetHeight + 20;
  for (const link of links) {
    const target = $("detail").querySelector(link.dataset.target);
    link.disabled = !target;
    if (target && (!active || target.getBoundingClientRect().top <= edge)) active = link;
    link.removeAttribute("aria-current");
  }
  // The final section may be too short to reach the top of the scroll area.
  if (pane.scrollTop > 0 && pane.scrollTop + pane.clientHeight >= pane.scrollHeight - 2) {
    active = links.filter(link => !link.disabled).at(-1) || active;
  }
  if (active) active.setAttribute("aria-current", "location");
}
function downloadReviews() {
  const entries = data.events.filter(e => review(e).status !== "pending" || review(e).note).map(e => {
    const task = data.tasks.find(task => task.task_id === e.task_id);
    return {
    task_id: e.task_id, file: e.file, line: e.line, fingerprint: e.fingerprint,
    record: e.record, raw: e.raw, flags: eventFlags(e),
    request: (e.record.event === "llm_request" ? e : byId.get(e.request_id))?.record ?? null,
    task: task ? {task_id: task.task_id, parent_task_id: task.parent_task_id, phase: task.phase, task_description: task.task_description} : null,
    context: contextEvents(e).map(input => ({file: input.file, line: input.line, fingerprint: input.fingerprint, record: input.record})),
    responses: turnResponses(e).map(response => response.record), tools: eventTools(e), review: review(e)
    };
  });
  const exportedAt = hostTime();
  const blob = new Blob([JSON.stringify({source: data.source, exported_at: exportedAt,
    snapshot_loaded_at: hostTime(data.loaded_at_ms), reviewed_events: entries}, null, 2)], {type: "application/json;charset=utf-8"});
  const url = URL.createObjectURL(blob), anchor = el("a");
  anchor.href = url; anchor.download = `investigator-audit-${exportedAt?.slice(0, 10) ?? "unknown-time"}.json`;
  document.body.append(anchor); anchor.click(); anchor.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
  notice(`已导出 ${entries.length} 条有标记或备注的审计记录。`);
}
async function load() {
  $("refresh").disabled = true;
  try {
    const previous = new Map(data ? data.events.map(e => [reviewKey(e), reviews.get(e.id)]) : []);
    let next;
    if (snapshot) next = JSON.parse(snapshot.textContent);
    else {
      const response = await fetch("/api/data", {cache: "no-store"});
      if (!response.ok) throw new Error(`读取失败，HTTP ${response.status}。请检查服务终端中的错误。`);
      next = await response.json();
    }
    data = next; byId = new Map(data.events.map(e => [e.id, e])); reviews = new Map();
    for (const event of data.events) {
      event.search = [event.raw, byId.get(event.request_id)?.raw || "", ...turnResponses(event).map(response => response.raw),
        ...contextEvents(event).map(input => input.raw), data.tasks.find(task => task.task_id === event.task_id)?.task_description || ""].join("\n").toLowerCase();
      const key = reviewKey(event);
      if (previous.get(key)) { reviews.set(event.id, previous.get(key)); continue; }
      try {
        const value = JSON.parse(localStorage.getItem(key) || "null");
        if (value && Object.hasOwn(REVIEW, value.status) && typeof value.note === "string") reviews.set(event.id, value);
      } catch (_) { notice("浏览器本地标记不可读取；可继续审计并导出记录。"); }
    }
    $("source").textContent = data.source;
    $("source").title = data.source;
    const loaded = hostTime(data.loaded_at_ms);
    $("loaded").textContent = `${snapshot ? "静态快照" : "已读取"} · ${loaded ?? "受调查电脑时区未知"}`;
    $("loaded").title = loaded ?? "";
    const currentTool = $("tool").value;
    $("tool").replaceChildren(new Option("全部工具", ""), ...[...new Set(data.events.flatMap(e => (e.tools || []).map(t => t.name)))].sort().map(t => new Option(t, t)));
    $("tool").value = currentTool;
    if (!$("tool").value) $("tool").value = "";
    if (!data.tasks.some(t => t.task_id === selectedTask)) selectedTask = null;
    drawTasks(); drawMetrics(); drawEvents();
    if (selectedId && byId.has(selectedId)) drawDetail(byId.get(selectedId));
    else { selectedId = null; if (filtered.length) { selectedId = filtered[0].id; drawEvents(); drawDetail(filtered[0]); } }
    if (data.diagnostics.length) notice(`有 ${data.diagnostics.length} 项解析或读取提示，点击“解析问题”查看。`);
  } catch (error) { notice(`无法加载日志：${error.message}`); }
  finally { $("refresh").disabled = !!snapshot; }
}
for (const [flag, [label]] of Object.entries(FLAGS)) $("flag").append(new Option(label, flag));
for (const id of ["search", "kind", "tool", "flag", "review-filter"]) {
  $(id).addEventListener(id === "search" ? "input" : "change", () => {
    if (id === "flag" && $("flag").value === "parse_error") $("kind").value = "parse_error";
    else if (id === "flag" && $("flag").value && !["llm_turn", "all"].includes($("kind").value)) $("kind").value = "llm_turn";
    page = 0; drawEvents();
    const current = filtered.find(event => event.id === selectedId) || filtered[0];
    if (current) { selectedId = current.id; drawEvents(); drawDetail(current); }
    else { selectedId = null; $("detail").replaceChildren(el("div", "empty", "没有符合筛选条件的记录。")); }
  });
}
$("prev").addEventListener("click", () => { page--; drawEvents(); });
$("next").addEventListener("click", () => { page++; drawEvents(); });
$("refresh").addEventListener("click", load);
$("export").addEventListener("click", () => { if (data) downloadReviews(); });
$("system").addEventListener("click", () => { if (data) showModal("系统日志", data.system_log || "未找到 system.log 或日志为空。"); });
$("diagnostics").addEventListener("click", () => { if (data) showModal("解析与读取问题", data.diagnostics.join("\n") || "未发现解析或读取问题。"); });
$("close-modal").addEventListener("click", () => $("modal").close());
$("modal-search").addEventListener("input", filterModal);
$("detail").closest(".detail-panel").addEventListener("scroll", updateDetailNavigation, {passive: true});
$("task-select").addEventListener("change", () => {
  selectTask($("task-select").value === "" ? null : Number($("task-select").value));
  setWorkspaceView(selectedTask === null ? "events" : "detail");
});
$("view-events").addEventListener("click", () => setWorkspaceView("events"));
$("view-detail").addEventListener("click", () => setWorkspaceView("detail"));
$("focus-view").addEventListener("click", () => {
  const focused = document.body.classList.toggle("focus-mode");
  $("focus-view").setAttribute("aria-pressed", String(focused));
  $("focus-view").textContent = focused ? "恢复三栏" : "聚焦详情";
});
document.addEventListener("click", event => {
  const menu = document.querySelector(".utilities");
  if (!menu.contains(event.target) || event.target.closest(".utility-menu button")) menu.open = false;
});
document.addEventListener("keydown", event => { if (event.key === "Escape") document.querySelector(".utilities").open = false; });
const narrowScreen = window.matchMedia("(max-width:900px)");
function resizeWorkspace() { $("run-overview").open = !narrowScreen.matches; updateDetailNavigation(); }
narrowScreen.addEventListener("change", resizeWorkspace);
resizeWorkspace();
if (snapshot) $("refresh").textContent = "静态快照";
load();
