"use strict";
const data = JSON.parse(document.querySelector("#data").textContent);
const { sdr, metrics, run, catalog, entries, rules, ksi, documentation } = data;
const main = document.querySelector("main");
const tabs = [
  "Overview",
  "KSIs",
  "Rules",
  "Checks",
  "Findings",
  "History",
  "SDR JSON",
];
const ids = { KSIs: "ksiId", Rules: "frrID" };
const rows = {
  KSIs: sdr.keySecurityIndicators,
  Rules: sdr.fedRampRequirements,
};
const impl = {
  KSIs: "ksiImplementationStatus",
  Rules: "frrImplementationStatus",
};
const statuses = ["Implemented", "Partially Implemented", "Not Implemented"];
function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (cls) node.className = cls;
  return node;
}
function route(tab, key) {
  return "#" + [tab, key].filter(Boolean).map(encodeURIComponent).join("/");
}
function link(tab, key, title) {
  const a = el("a", title || key || tab);
  a.href = route(tab, key);
  return a;
}
function add(tag, value, parent = main, cls) {
  const node = el(tag, value, cls);
  parent.append(node);
  return node;
}
// Catalog prose supports inline code and emphasis. All content stays in text nodes.
function prose(text) {
  const span = el("span");
  for (const part of text.split(/(`[^`\n]+`|\*\*[^*\n]+\*\*)/g)) {
    if (part.length > 2 && part.startsWith("`") && part.endsWith("`"))
      span.append(el("code", part.slice(1, -1)));
    else if (part.length > 4 && part.startsWith("**") && part.endsWith("**"))
      span.append(el("strong", part.slice(2, -2)));
    else span.append(part);
  }
  return span;
}
function disclosure(label) {
  const panel = add("details");
  add("summary", label, panel);
  return panel;
}
function detailHeading(tab, key, title) {
  main.classList.add("reading");
  const path = add("p", undefined, main, "detail-path");
  path.append(link(tab), " / ", el("code", key));
  add("h2", title, main, "detail-title");
}
function chip(word) {
  return el("span", word.replace("_", " "), "chip");
}
function checksFor(key) {
  return Object.keys(catalog).filter((c) =>
    catalog[c].requirements.some((r) => r.id === key),
  );
}
function sourcePath(tab, id) {
  return `sdr/${tab === "KSIs" ? "ksi" : "rules"}/${id}.yaml`;
}
function result(key) {
  return run.checks[key]?.result || "not_run";
}
function series(values, days, calendar = false) {
  const strip = el("span", undefined, calendar ? "calendar" : "strip");
  for (const d of days) {
    const v = values[d] || "not_run";
    const cell = el("span", undefined, "cell " + v);
    cell.title = d + " · " + v.replace("_", " ");
    cell.setAttribute("aria-label", cell.title);
    strip.append(cell);
  }
  return strip;
}
function legend(states = ["pass", "fail", "unknown", "not_run"]) {
  const box = add("p", undefined, main, "legend");
  for (const state of states)
    box.append(el("i", undefined, "cell " + state), state.replace("_", " "));
}
function table(headers, values, parent = main) {
  const tbl = add("table", undefined, add("div", undefined, parent, "scroll"));
  const tr = tbl.createTHead().insertRow();
  const body = tbl.createTBody();
  function draw() {
    body.replaceChildren();
    for (const record of values) {
      const row = body.insertRow();
      for (const value of record)
        row
          .insertCell()
          .append(value instanceof Node ? value : String(value ?? ""));
    }
  }
  headers.forEach((name, i) => {
    const button = add("button", name, add("th", undefined, tr));
    let direction = 1;
    button.title = "Sort by " + name;
    button.onclick = () => {
      const text = (v) => String(v?.textContent ?? v);
      values.sort(
        (a, b) =>
          direction *
          text(a[i]).localeCompare(text(b[i]), undefined, { numeric: true }),
      );
      direction *= -1;
      draw();
    };
  });
  draw();
}
function targetTable(key) {
  const check = run.checks[key];
  const targets = Object.entries(check?.targets || {});
  if (!targets.length)
    return add(
      "p",
      check ? "No configured targets." : "Check did not run.",
    );
  if (check.verdict)
    return table(
      ["Target", "Verdict", "Evidence coverage"],
      targets.map(([name, t]) => [name, chip(t.verdict), chip(t.evidence_coverage)]),
    );
  table(
    ["Target", "Result"],
    targets.map(([name, t]) => [name, chip(t.result)]),
  );
}
function overview() {
  add(
    "p",
    run.environment +
      " · Run " +
      run.run_id +
      " · Evidence day " +
      run.covers_date,
  );
  for (const msg of data.alarms) add("p", msg, main, "notice");
  const stats = add("div", undefined, main, "stats");
  for (const [name, items, states] of [
    ...Object.keys(rows).map((t) => [
      t,
      rows[t].map((r) => r[impl[t]]),
      statuses,
    ]),
    [
      "Checks",
      Object.keys(catalog).map(result),
      ["pass", "fail", "incomplete", "error", "not_run"],
    ],
  ]) {
    const card = add("section", undefined, stats, "card");
    add("h3", name, card);
    for (const state of states)
      add(
        "div",
        items.filter((i) => i === state).length +
          "  " +
          state.replace("_", " "),
        card,
      );
  }
  add("h3", "Documentation coverage");
  for (const [tab, items] of Object.entries(rows)) {
    const missing = items.map(row => row[ids[tab]]).filter(id =>
      ["Missing file", "No text"].includes(documentation[id]));
    const summary = `${tab} · ${items.length - missing.length} of ${items.length} with text`;
    if (missing.length) {
      const panel = disclosure(summary);
      table(["Source file", "Documentation"], missing.map(id => [
        link(tab, id, sourcePath(tab, id)), documentation[id],
      ]), panel);
    } else {
      add("p", summary);
    }
  }
  add("h3", "Share of KSIs passing · last 30 days");
  const strip = add("div", undefined, main, "strip");
  for (const day of metrics.days.slice(-30)) {
    const count = Object.values(metrics.ksis).filter(
      (k) => k.daily[day] === "pass",
    ).length;
    const total = rows.KSIs.length;
    const cell = add("span", undefined, strip, "cell");
    cell.style.background =
      "color-mix(in srgb,var(--pass) " +
      (count / total) * 100 +
      "%,var(--not_run))";
    cell.style.width = "12px";
    cell.title = day + " · " + count + " of " + total + " passing";
  }
}
function selectFilter(parent, name, values) {
  const label = add("label", name, parent);
  const select = add("select", undefined, label);
  for (const value of ["", ...values]) {
    const option = add("option", value || "All", select);
    option.value = value;
  }
  return select;
}
function listRequirements(tab) {
  const isKsi = tab === "KSIs",
    source = isKsi ? ksi : rules,
    group = isKsi ? "family" : "ruleset";
  const filters = add("div", undefined, main, "filters");
  const family = selectFilter(
    filters,
    isKsi ? "Family" : "Ruleset",
    [...new Set(Object.values(source).map((r) => r[group]))].sort(),
  );
  const state = selectFilter(filters, "Implementation status", statuses);
  const docs = selectFilter(filters, "Documentation", ["Missing file", "No text", "Draft", "Reviewed"]);
  const wrapper = add("div");
  function draw() {
    wrapper.replaceChildren();
    const displayed = [];
    for (const row of rows[tab]) {
      const id = row[ids[tab]],
        req = source[id],
        status = row[impl[tab]],
        checks = checksFor(id);
      if (
        (state.value && status !== state.value) ||
        (docs.value && documentation[id] !== docs.value) ||
        (family.value && req[group] !== family.value)
      )
        continue;
      const c = el("div");
      for (const key of checks)
        c.append(link("Checks", key), chip(result(key)), el("br"));
      const first = [link(tab, id), req.name, status];
      displayed.push(
        isKsi
          ? [
              ...first,
              checks.length + (checks.length < 2 ? " · below 2" : ""),
              c,
              series(metrics.ksis[id].daily, metrics.days.slice(-30)),
              documentation[id],
            ]
          : [...first, req.ruleset, req.force, documentation[id], c],
      );
    }
    table(
      isKsi
        ? [
            "KSI",
            "Name",
            "Status",
            "Check count",
            "Latest results",
            "Last 30 days",
            "Documentation",
          ]
        : ["Rule", "Name", "Status", "Ruleset", "Force", "Documentation", "Checks"],
      displayed,
      wrapper,
    );
  }
  family.onchange = state.onchange = docs.onchange = draw;
  draw();
  if (!isKsi) {
    add("h3", "Not applicable");
    table(["Rule", "Reason"], Object.entries(data.exclusions));
  }
}
function details(tab, id) {
  const isKsi = tab === "KSIs",
    req = (isKsi ? ksi : rules)[id],
    entry = entries[id] || {};
  detailHeading(tab, id, req.name);
  add("p", req.statement || "No Class C statement.");
  if (Array.isArray(req.following_information) && req.following_information.every(v => typeof v === "string")) {
    const list = add("ol");
    for (const item of req.following_information) add("li", item, list);
  } else if (req.following_information) {
    add("pre", typeof req.following_information === "string"
      ? req.following_information : JSON.stringify(req.following_information, null, 2));
  }
  add(
    "p",
    rows[tab].find((r) => r[ids[tab]] === id)[impl[tab]] +
      " · " + documentation[id],
  );
  add("p").append(el("code", sourcePath(tab, id)));
  for (const field of isKsi
    ? ["measures", "automation", "validation", "gaps"]
    : ["implementation", "verification", "validation", "evidence"]) {
    const value = entry[field];
    if (!value?.length) continue;
    add("h3", field[0].toUpperCase() + field.slice(1));
    if (Array.isArray(value)) {
      const list = add("ul");
      for (const item of value)
        add("li", undefined, list).append(prose(typeof item === "string" ? item : item.description + " · " + item.location));
    } else add("p").append(prose(value));
  }
  for (const key of checksFor(id)) {
    add("h3").append(link("Checks", key));
    add("p", catalog[key].requirements.find((r) => r.id === id).why);
    targetTable(key);
  }
  if (isKsi) {
    add("h3", "Last 365 days");
    legend();
    main.append(series(metrics.ksis[id].daily, metrics.days, true));
  }
}
function findings(key, showCheckName = true) {
  const check = run.checks[key];
  if (!check) return;
  const groups = { violation: [], incomplete: [], error: [] };
  if (!Object.keys(check.targets).length)
    groups.error.push(["No targets", "No configured targets.", ""]);
  for (const [name, t] of Object.entries(check.targets)) {
    if (t.error) groups.error.push([name, t.error, ""]);
    for (const d of t.denials || []) {
      const rule = catalog[key]?.rules[d.rule] || {};
      groups[d.kind].push([
        name,
        (rule.title || d.rule) + " · " + d.message,
        prose(rule.fix || ""),
      ]);
    }
  }
  for (const [kind, items] of Object.entries(groups))
    if (items.length) {
      const heading = { violation: "Violations", incomplete: "Incomplete evidence", error: "Collection errors" }[kind];
      add("h3", showCheckName ? key + " · " + heading : heading);
      if (kind === "error") table(["Target", "Error"], items.map(([name, message]) => [name, message]));
      else table(["Target", "Finding", "Fix"], items);
    }
}
function checkDetail(key) {
  const check = catalog[key];
  detailHeading("Checks", key, check.title);
  add("p", undefined, main, "lede").append(prose(check.description));
  const meta = add("p", undefined, main, "check-meta");
  const latest = run.checks[key];
  if (latest?.verdict) {
    meta.append("Verdict ", chip(latest.verdict), "Evidence coverage ", chip(latest.evidence_coverage));
  } else {
    const status = chip(result(key));
    status.dataset.result = result(key);
    meta.append(status);
  }
  meta.append(check.frequency + " · " + check.targets + " · " + check.kind + " check");
  for (const r of check.requirements) {
    const mapping = add("p", undefined, main, "mapping");
    mapping.append(link(ksi[r.id] ? "KSIs" : "Rules", r.id), " ", prose(r.why));
  }
  add("h3", "Latest results");
  targetTable(key);
  findings(key, false);
  add("h3", "Last 30 days");
  main.append(series(data.checkDays[key], metrics.days.slice(-30)));
  legend(["pass", "fail", "incomplete", "error", "not_run"]);
  const limits = disclosure("Coverage limits (" + check.limits.length + ")");
  const list = add("ul", undefined, limits);
  for (const line of check.limits) add("li", undefined, list).append(prose(line));
  const reference = disclosure("Policy rules (" + Object.keys(check.rules).length + ")");
  table(
    ["Rule", "Kind", "Finding", "Fix"],
    Object.entries(check.rules).map(([k, r]) => [el("code", k), r.kind, r.title, prose(r.fix)]),
    reference,
  );
  add("p", undefined, reference).append(el("code", "checks/" + key + "/collect"), " · ", el("code", "checks/" + key + "/policy.rego"));
}
function historyTab() {
  const filters = add("div", undefined, main, "filters");
  const group = add("fieldset", undefined, filters, "history-group");
  add("legend", "Requirements", group);
  let tab = "KSIs";
  for (const [value, label] of [["KSIs", "KSIs"], ["Rules", "FedRAMP rules"]]) {
    const choice = add("label", undefined, group);
    const radio = add("input", undefined, choice);
    radio.type = "radio";
    radio.name = "history-type";
    radio.value = value;
    radio.checked = value === tab;
    choice.append(label);
    radio.onchange = () => {
      tab = value;
      draw();
    };
  }
  const scale = selectFilter(filters, "Window", ["30 days", "365 days"]);
  scale.remove(0);
  legend();
  const grid = add("div");
  function draw() {
    grid.replaceChildren();
    const days = metrics.days.slice(-parseInt(scale.value, 10));
    const isKsi = tab === "KSIs";
    const values = rows[tab].map(row => {
      const id = row[ids[tab]];
      const daily = isKsi ? metrics.ksis[id].daily : data.ruleDays[id];
      return [link(tab, id), (isKsi ? ksi : rules)[id].name,
              daily ? series(daily, days) : "No linked checks"];
    });
    table([isKsi ? "KSI" : "Rule", "Name", days[0] + " through " + days.at(-1)], values, grid);
  }
  scale.onchange = draw;
  draw();
}
function render() {
  const [tab = "Overview", key] = location.hash
    .slice(1)
    .split("/")
    .filter(Boolean)
    .map(decodeURIComponent);
  const nav = document.querySelector("nav");
  nav.replaceChildren();
  for (const item of tabs) {
    const a = link(item);
    if (item === tab) a.setAttribute("aria-current", "page");
    nav.append(a);
  }
  main.replaceChildren();
  main.classList.remove("reading");
  if (key && rows[tab]?.some((r) => r[ids[tab]] === key)) return details(tab, key);
  if (key && tab === "Checks" && Object.hasOwn(catalog, key)) return checkDetail(key);
  add("h2", tab);
  if (rows[tab]) listRequirements(tab);
  else if (tab === "Checks")
    table(
      ["Check", "Title", "Kind", "Targets", "Verdict", "Evidence coverage", "Target results"],
      Object.entries(catalog).map(([k, c]) => [
        link(tab, k),
        c.title,
        c.kind,
        c.targets,
        run.checks[k]?.verdict ?? "—",
        run.checks[k]?.evidence_coverage ?? "—",
        Object.entries(run.checks[k]?.targets || {})
          .map(([n, t]) => n + " · " + t.result)
          .join(", ") || result(k),
      ]),
    );
  else if (tab === "Findings") {
    Object.keys(run.checks).forEach(key => findings(key));
    if (main.children.length === 1) add("p", "No findings in the latest run.");
  } else if (tab === "History") historyTab();
  else if (tab === "SDR JSON") add("pre", JSON.stringify(sdr, null, 2));
  else overview();
}
addEventListener("hashchange", render);
render();
