"use strict";
const el = id => document.getElementById(id);
const pick = el("case-picker");
let active = 0;
let selected, review;
const decisions = new Map();

function node(tag, text, cls) {
  const item = document.createElement(tag);
  if (text) item.textContent = text;
  if (cls) item.className = cls;
  return item;
}
async function request(path) {
  const response = await fetch(path, { headers: { Accept: "application/json" }, signal: AbortSignal.timeout(15000) });
  if (!response.ok) throw new Error("Request failed");
  return response.json();
}
function step(label, detail) {
  const li = node("li");
  const row = node("div");
  row.append(node("strong", label), node("p", detail));
  li.append(node("span", String(el("timeline").children.length + 1).padStart(2, "0"), "time"), row);
  el("timeline").append(li);
}
function showDecision(decision) {
  decisions.set(selected.id, decision);
  el("decision").textContent = decision;
  el("decision-actions").hidden = true;
  el("decision-status").textContent = "Decision recorded for this page session.";
  step("Analyst decision", decision);
}
function renderReview(result) {
  review = result;
  el("priority").textContent = result.priority;
  el("rationale").textContent = result.reason;
  el("next-step").textContent = result.next_step;
  el("review-box").hidden = false;
  el("decision").textContent = "";
  step("Recommendation prepared", result.priority + ": " + result.next_step);
  const prior = decisions.get(selected.id);
  el("decision-actions").hidden = Boolean(prior);
  el("decision-status").textContent = "An analyst decision is required. No action is executed.";
  if (prior) showDecision(prior);
}
async function selectCase() {
  const run = ++active;
  selected = undefined;
  review = undefined;
  el("case-view").hidden = true;
  el("review-box").hidden = true;
  el("workspace-status").textContent = "Loading evidence…";
  try {
    const detail = await request("/api/cases/" + encodeURIComponent(pick.value));
    if (run !== active) return;
    selected = detail;
    el("case-key").textContent = detail.id + " • " + detail.area;
    el("case-title").textContent = detail.title;
    el("case-summary").textContent = detail.summary;
    el("evidence-list").replaceChildren();
    for (const row of detail.evidence) {
      const item = node("li");
      item.append(node("strong", row.label), node("br"), node("small", row.detail));
      el("evidence-list").append(item);
    }
    el("timeline").replaceChildren();
    step("Case opened", "Loaded the synthetic case and its evidence from the API.");
    el("case-view").hidden = false;
    el("review-button").disabled = false;
    el("workspace-status").textContent = "";
  } catch {
    if (run === active) el("workspace-status").textContent = "We couldn’t load this case. Choose a case or try again.";
  }
}
async function runReview() {
  if (!selected || review) return;
  const run = active;
  el("review-button").disabled = true;
  try {
    const result = await request("/api/cases/" + encodeURIComponent(selected.id) + "/review");
    if (run !== active) return;
    renderReview(result);
    el("workspace-status").textContent = "";
  } catch {
    if (run !== active) return;
    el("workspace-status").textContent = "The recommendation couldn’t load. Try again.";
    el("review-button").disabled = false;
  }
}
async function start() {
  pick.disabled = true;
  el("retry").hidden = true;
  el("workspace-status").textContent = "Loading sample workspace…";
  try {
    const { cases, disclosures, evidence_count } = await request("/api/workspace");
    el("cases-count").textContent = cases.length;
    el("evidence-count").textContent = evidence_count;
    el("reports-count").textContent = disclosures.length;
    pick.replaceChildren(...cases.map(item => {
      const option = node("option", item.title);
      option.value = item.id;
      return option;
    }));
    el("reports").replaceChildren(...disclosures.map(item => {
      const card = node("article", "", "panel");
      const link = node("a", "Open original report", "report-link");
      link.href = item.url;
      card.append(node("p", item.publisher + " • " + item.date, "kicker"), node("h3", item.title), node("p", item.summary), link);
      return card;
    }));
    pick.disabled = false;
    await selectCase();
  } catch {
    el("workspace-status").textContent = "The workspace couldn’t load. Try again in a moment.";
    el("retry").hidden = false;
  }
}
pick.addEventListener("change", selectCase);
el("retry").addEventListener("click", start);
el("review-button").addEventListener("click", runReview);
el("accept").addEventListener("click", () => { if (review) showDecision("Accepted recommendation: " + review.next_step); });
el("defer").addEventListener("click", () => { if (review) showDecision("Deferred decision pending additional evidence."); });
start();
