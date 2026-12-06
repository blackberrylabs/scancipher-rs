// scancipher-rs frontend: four views over one engine. No scan
// logic here: every action is a Tauri command that calls `core`
// and returns a serialized ScanReport, which this layer only
// renders and passes back untouched for exports.

import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { save } from "@tauri-apps/plugin-dialog";
import type { CryptoItem, ExportFormat, MigrationPriority, ScanReport, Severity } from "./types";

let report: ScanReport | null = null;
let scanning = false;

const severityOrder: Severity[] = ["critical", "high", "medium", "low", "info"];
const priorityRank: Record<MigrationPriority, number> = { high: 0, medium: 1, low: 2 };

// Selected filters, defaulting to everything on.
const severityFilters = new Set<Severity>(severityOrder);
const categoryFilters = new Set<string>();

const $ = <T extends HTMLElement>(id: string): T => {
  const el = document.getElementById(id);
  if (!el) throw new Error(`missing element #${id}`);
  return el as T;
};

// Escape repository-controlled strings before they enter innerHTML:
// file names and rule metadata come from the scanned target, never
// from this code. Attribute context included (quotes).
const esc = (value: unknown): string =>
  String(value).replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c] as string,
  );

// ---------------------------------------------------------------- views

function showView(name: string): void {
  for (const v of ["target", "report", "actions", "export"]) {
    $(`view-${v}`).classList.toggle("hidden", v !== name);
    document.querySelector(`[data-nav="${v}"]`)?.setAttribute("data-active", String(v === name));
  }
}

document.querySelectorAll("[data-nav]").forEach((btn) => {
  btn.addEventListener("click", () => showView(btn.getAttribute("data-nav")!));
});

// ---------------------------------------------------------------- scans

function setScanState(label: string | null): void {
  scanning = label !== null;
  $("scan-state").classList.toggle("hidden", label === null);
  $("scan-label").textContent = label ?? "";
  $("endpoint-button").toggleAttribute("disabled", scanning);
  $("dropzone").classList.toggle("opacity-50", scanning);
}

function setScanError(message: string | null): void {
  $("scan-error").classList.toggle("hidden", message === null);
  $("scan-error").textContent = message ?? "";
}

function onReport(next: ScanReport): void {
  report = next;
  severityFilters.clear();
  for (const s of severityOrder) severityFilters.add(s);
  categoryFilters.clear();
  for (const c of categories()) categoryFilters.add(c);
  renderReport();
  renderActions();
  $("export-content").classList.remove("hidden");
  $("export-placeholder").classList.add("hidden");
  $("export-status").textContent = "";
  showView("report");
}

function categories(): string[] {
  return [...new Set((report?.items ?? []).map((i) => i.category))].sort();
}

async function scanDirectory(root: string): Promise<void> {
  if (scanning) return;
  setScanError(null);
  setScanState("Scanning\u2026");
  $("dropzone-status").textContent = `Scanning ${root}`;
  try {
    onReport(await invoke<ScanReport>("scan_repo", { root }));
  } catch (e) {
    setScanError(String(e));
  } finally {
    setScanState(null);
    $("dropzone-status").textContent = report
      ? `Last target: ${report.target.root ?? report.target.host}`
      : "Waiting for a folder";
  }
}

async function scanEndpoint(host: string, port: number): Promise<void> {
  if (scanning) return;
  setScanError(null);
  setScanState(`Auditing ${host}:${port}\u2026 (bounded to 20 seconds)`);
  try {
    onReport(await invoke<ScanReport>("scan_endpoint", { host, port }));
  } catch (e) {
    setScanError(String(e));
  } finally {
    setScanState(null);
  }
}

// Folder drag and drop: the webview reports OS-level drop events
// with real paths, the HTML5 drop event cannot.
const webview = getCurrentWebview();
void webview.onDragDropEvent((event) => {
  if (scanning) return;
  if (event.payload.type === "enter" || event.payload.type === "over") {
    $("dropzone").classList.add("border-cyan-500", "bg-cyan-500/5");
  } else {
    $("dropzone").classList.remove("border-cyan-500", "bg-cyan-500/5");
  }
  if (event.payload.type === "drop") {
    const path = event.payload.paths.at(0);
    if (path) void scanDirectory(path);
  }
});

$("endpoint-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const host = ($("host-input") as HTMLInputElement).value.trim();
  if (!host) return;
  const portField = ($("port-input") as HTMLInputElement).value.trim();
  const port = portField ? Number(portField) : 443;
  void scanEndpoint(host, port);
});

void listen<{ files_done: number }>("scan-progress", (event) => {
  if (scanning) $("scan-label").textContent = `Scanning\u2026 ${event.payload.files_done} files processed`;
});

// ---------------------------------------------------------------- report

function severityBadge(severity: Severity): string {
  const label = `<span class="badge badge-${severity}">${severity}</span>`;
  return label;
}

function locationText(item: CryptoItem): string {
  if (item.location.kind === "code") {
    return `${item.location.file}:${item.location.line}:${item.location.column}`;
  }
  return `${item.location.host}:${item.location.port}`;
}

function renderReport(): void {
  if (!report) return;
  $("report-placeholder").classList.add("hidden");
  $("report-content").classList.remove("hidden");

  // Quantum block on top: exposure first, the reader must never
  // confuse it with the severity counters.
  const q = report.quantum;
  const exposureText: Record<string, string> = {
    none: "No classical asymmetric cryptography detected",
    "legacy-only": "Classical asymmetric cryptography, short-lived data only",
    "long-lived": "Classical asymmetric cryptography protecting long-lived data",
    "at-risk": "Asymmetric cryptography breakable today: migrate immediately",
  };
  const priorities = q.migration_priorities;
  $("quantum-block").innerHTML = `
    <div class="flex items-center gap-3 flex-wrap">
      <span class="text-xs font-semibold uppercase tracking-wider text-slate-400">Quantum exposure</span>
      <span class="badge ${q.exposure === "at-risk" ? "badge-critical" : q.exposure === "none" ? "badge-info" : "badge-medium"}">${q.exposure}</span>
      ${q.at_risk ? '<span class="badge badge-critical">at risk</span>' : ""}
    </div>
    <p class="text-sm text-slate-400 mt-1">${exposureText[q.exposure]}</p>
    <div class="grid grid-cols-2 sm:grid-cols-5 gap-4 mt-4 text-sm">
      <div><div class="text-slate-500 text-xs uppercase tracking-wider">Classical usages</div><div class="text-white font-semibold">${q.classical_usages}</div></div>
      <div><div class="text-slate-500 text-xs uppercase tracking-wider">Long-lived</div><div class="text-white font-semibold">${q.long_lived_usages}</div></div>
      <div><div class="text-slate-500 text-xs uppercase tracking-wider">PQC-ready usages</div><div class="text-white font-semibold">${q.pqc_ready_usages}</div></div>
      <div><div class="text-slate-500 text-xs uppercase tracking-wider">High priority</div><div class="text-white font-semibold">${priorities.high}</div></div>
      <div><div class="text-slate-500 text-xs uppercase tracking-wider">Medium / Low</div><div class="text-white font-semibold">${priorities.medium} / ${priorities.low}</div></div>
    </div>`;

  const s = report.summary;
  const chip = (label: string, value: number, cls: string) =>
    `<span class="badge ${cls}">${label}: ${value}</span>`;
  $("summary-chips").innerHTML =
    chip("critical", s.critical, "badge-critical") +
    chip("high", s.high, "badge-high") +
    chip("medium", s.medium, "badge-medium") +
    chip("low", s.low, "badge-low") +
    chip("info", s.info, "badge-info") +
    `<span class="badge bg-slate-700/30 text-slate-300">suppressed: ${s.suppressed}</span>` +
    `<span class="badge bg-slate-700/30 text-slate-300">files scanned: ${report.files_scanned}</span>` +
    `<span class="badge bg-slate-700/30 text-slate-300">files skipped: ${report.files_skipped}</span>`;

  // Filters: severity checkboxes and category checkboxes.
  $("severity-filters").innerHTML = severityOrder
    .map(
      (sev) =>
        `<label class="flex items-center gap-1.5 text-sm text-slate-300"><input type="checkbox" data-sev="${sev}" ${severityFilters.has(sev) ? "checked" : ""}/> ${sev}</label>`,
    )
    .join("");
  $("category-filters").innerHTML = categories()
    .map(
      (cat) =>
        `<label class="flex items-center gap-1.5 text-sm text-slate-300"><input type="checkbox" data-cat="${esc(cat)}" ${categoryFilters.has(cat) ? "checked" : ""}/> ${esc(cat)}</label>`,
    )
    .join("");
  document.querySelectorAll("[data-sev]").forEach((el) =>
    el.addEventListener("change", () => {
      const sev = (el as HTMLInputElement).getAttribute("data-sev") as Severity;
      (el as HTMLInputElement).checked ? severityFilters.add(sev) : severityFilters.delete(sev);
      renderFindings();
    }),
  );
  document.querySelectorAll("[data-cat]").forEach((el) =>
    el.addEventListener("change", () => {
      const cat = (el as HTMLInputElement).getAttribute("data-cat")!;
      (el as HTMLInputElement).checked ? categoryFilters.add(cat) : categoryFilters.delete(cat);
      renderFindings();
    }),
  );

  renderFindings();
}

function renderFindings(): void {
  if (!report) return;
  const items = report.items.filter(
    (i) => severityFilters.has(i.severity) && categoryFilters.has(i.category),
  );
  $("findings-body").innerHTML = items
    .map(
      (i) => `
      <tr class="hover:bg-slate-900/60">
        <td class="px-3 py-2 whitespace-nowrap">${severityBadge(i.severity)}</td>
        <td class="px-3 py-2 font-mono text-xs text-cyan-300">${esc(i.rule_id)}<div class="text-slate-400 font-sans text-xs">${esc(i.title)}</div></td>
        <td class="px-3 py-2 whitespace-nowrap text-slate-300">${esc(i.algorithm)}${i.origin === "dependency" ? ' <span class="badge bg-slate-700/30 text-slate-400">dep</span>' : ""}</td>
        <td class="px-3 py-2 font-mono text-xs text-slate-400">${esc(locationText(i))}</td>
        <td class="px-3 py-2 text-slate-300">${esc(i.recommendation)}</td>
      </tr>`,
    )
    .join("");
}

// ---------------------------------------------------------------- actions

function renderActions(): void {
  if (!report) return;
  $("actions-placeholder").classList.add("hidden");
  $("actions-content").classList.remove("hidden");

  // Migration candidates: classical asymmetric detections carrying a
  // NIST target. Grouped by rule; the group's priority is its worst
  // detection, the scope is the number of detections to migrate.
  const groups = new Map<string, { item: CryptoItem; count: number }>();
  for (const item of report.items) {
    if (!item.migration) continue;
    const g = groups.get(item.rule_id);
    if (g) {
      g.count += 1;
      // Worst priority wins: high beats medium beats low.
      if (priorityRank[item.migration_priority ?? "low"] < priorityRank[g.item.migration_priority ?? "low"]) {
        g.item = item;
      }
    } else {
      groups.set(item.rule_id, { item, count: 1 });
    }
  }
  const top = [...groups.values()]
    .sort((a, b) => {
      const pa = priorityRank[a.item.migration_priority ?? "low"];
      const pb = priorityRank[b.item.migration_priority ?? "low"];
      return pa !== pb ? pa - pb : b.count - a.count;
    })
    .slice(0, 5);

  $("actions-list").innerHTML = top
    .map((g, index) => {
      const p = g.item.migration_priority ?? "low";
      const pBadge = `<span class="badge ${p === "high" ? "badge-critical" : p === "medium" ? "badge-medium" : "badge-low"}">${p} priority</span>`;
      return `
      <li class="rounded-xl border border-slate-800 bg-slate-900/40 p-4 flex gap-4 items-start">
        <div class="text-2xl font-bold text-slate-600 w-8 text-center">${index + 1}</div>
        <div class="flex-1">
          <div class="flex items-center gap-2 flex-wrap">${pBadge}<span class="font-mono text-xs text-cyan-300">${esc(g.item.rule_id)}</span><span class="badge bg-slate-700/30 text-slate-300">${g.count} detection${g.count > 1 ? "s" : ""}</span></div>
          <p class="text-sm text-white mt-1 font-medium">${esc(g.item.title)}</p>
          <p class="text-sm text-slate-400 mt-1">Migrate to <span class="text-cyan-300 font-medium">${esc(g.item.migration)}</span></p>
          <p class="text-xs text-slate-500 mt-1">${esc(g.item.recommendation)}</p>
        </div>
      </li>`;
    })
    .join("");
}

// ---------------------------------------------------------------- export

document.querySelectorAll("[data-export]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    if (!report) return;
    const format = btn.getAttribute("data-export") as ExportFormat;
    const defaultName =
      format === "json" ? "scancipher-report.json" : format === "cbom" ? "scancipher-cbom.json" : "scancipher.sarif.json";
    const path = await save({
      defaultPath: defaultName,
      filters: [{ name: defaultName, extensions: ["json"] }],
    });
    if (!path) return;
    try {
      // The report stays server side (application state): the
      // webview only picks the destination and the format.
      const written = await invoke<string>("export_report", { format, path });
      $("export-status").textContent = `Written: ${written}`;
    } catch (e) {
      $("export-status").textContent = String(e);
    }
  });
});
