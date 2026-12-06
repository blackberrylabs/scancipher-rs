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
    $("dropzone").classList.add("border-cyan-400", "bg-cyan-500/10");
  } else {
    $("dropzone").classList.remove("border-cyan-400", "bg-cyan-500/10");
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
  // Quantum hero on top: exposure first, the reader must never
  // confuse it with the severity counters. One accent per verdict,
  // one dominant figure, the secondary metrics demoted to a quiet
  // caption row.
  const q = report.quantum;
  const exposureText: Record<string, string> = {
    none: "No classical asymmetric cryptography detected",
    "legacy-only": "Classical asymmetric cryptography, short-lived data only",
    "long-lived": "Classical cryptography protecting long-lived data: harvest now, decrypt later",
    "at-risk": "Migrate immediately: an asymmetric algorithm in use is breakable today",
  };
  const accent =
    q.exposure === "at-risk"
      ? { bar: "border-l-red-500/70", wash: "bg-gradient-to-r from-red-950/30 via-slate-900/60 to-slate-900/60", pill: "badge-critical", figure: "text-red-400" }
      : q.exposure === "none"
        ? { bar: "border-l-sky-500/60", wash: "bg-slate-900/60", pill: "badge-info", figure: "text-sky-300" }
        : { bar: "border-l-amber-500/60", wash: "bg-slate-900/60", pill: "badge-medium", figure: "text-white" };
  const priorities = q.migration_priorities;
  $("quantum-block").innerHTML = `
    <div class="rounded-xl border border-slate-700/80 border-l-4 ${accent.bar} ${accent.wash} p-6">
      <div class="flex flex-wrap items-center justify-between gap-x-8 gap-y-4">
        <div class="min-w-0">
          <div class="flex items-center gap-3 flex-wrap">
            <span class="text-xs font-semibold uppercase tracking-wider text-slate-400">Quantum exposure</span>
            <span class="badge ${accent.pill}">${q.exposure}</span>
          </div>
          <p class="text-2xl font-semibold text-white mt-2.5">${exposureText[q.exposure]}</p>
        </div>
        <div class="shrink-0 text-right">
          <div class="text-5xl font-semibold tabular-nums leading-none ${accent.figure}">${q.classical_usages}</div>
          <div class="ml-auto w-44 text-xs text-slate-400 mt-2">classical asymmetric usages to migrate</div>
        </div>
      </div>
      <div class="grid grid-cols-2 sm:grid-cols-4 gap-x-6 gap-y-2 mt-5 pt-4 border-t border-slate-800 text-sm">
        <div><span class="font-semibold text-slate-200 tabular-nums">${q.long_lived_usages}</span> <span class="text-slate-500">long-lived ${q.long_lived_usages === 1 ? "usage" : "usages"}</span></div>
        <div><span class="font-semibold text-slate-200 tabular-nums">${q.pqc_ready_usages}</span> <span class="text-slate-500">PQC-ready ${q.pqc_ready_usages === 1 ? "usage" : "usages"}</span></div>
        <div><span class="font-semibold text-slate-200 tabular-nums">${priorities.high}</span> <span class="text-slate-500">high-priority ${priorities.high === 1 ? "migration" : "migrations"}</span></div>
        <div><span class="font-semibold text-slate-200 tabular-nums">${priorities.medium} / ${priorities.low}</span> <span class="text-slate-500">medium / low priority migrations</span></div>
      </div>
    </div>`;

  // One toolbar: the per-severity and per-category counts live inside
  // the filter chips, so the old summary strip disappears.
  const s = report.summary;
  const sevCount: Record<Severity, number> = {
    critical: s.critical,
    high: s.high,
    medium: s.medium,
    low: s.low,
    info: s.info,
  };
  const sevCountColor: Record<Severity, string> = {
    critical: "text-red-400",
    high: "text-orange-400",
    medium: "text-amber-300",
    low: "text-slate-400",
    info: "text-sky-300",
  };
  const catCount = new Map<string, number>();
  for (const item of report.items) catCount.set(item.category, (catCount.get(item.category) ?? 0) + 1);

  // Filters: severity checkboxes and category checkboxes.
  $("severity-filters").innerHTML = severityOrder
    .map(
      (sev) =>
        `<label class="filter-chip"><input type="checkbox" data-sev="${sev}" ${severityFilters.has(sev) ? "checked" : ""}/><span>${sev}</span><span class="filter-count ${sevCountColor[sev]}">${sevCount[sev]}</span></label>`,
    )
    .join("");
  $("category-filters").innerHTML = categories()
    .map(
      (cat) =>
        `<label class="filter-chip"><input type="checkbox" data-cat="${esc(cat)}" ${categoryFilters.has(cat) ? "checked" : ""}/><span>${esc(cat)}</span><span class="filter-count">${catCount.get(cat) ?? 0}</span></label>`,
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

// Severity first, then location: the engine emits walk order, and
// with the location column gone the ordering had no visible reason.
const severityRank: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

function renderFindings(): void {
  if (!report) return;
  const items = report.items
    .filter((i) => severityFilters.has(i.severity) && categoryFilters.has(i.category))
    .sort((a, b) => {
      const rank = severityRank[a.severity] - severityRank[b.severity];
      if (rank !== 0) return rank;
      const ka = locationText(a);
      const kb = locationText(b);
      return ka < kb ? -1 : ka > kb ? 1 : 0;
    });
  $("findings-body").innerHTML = items
    .map(
      (i) => `
      <tr class="hover:bg-slate-800/40 transition-colors duration-100">
        <td class="px-4 py-3 align-top whitespace-nowrap">${severityBadge(i.severity)}</td>
        <td class="px-4 py-3 align-top">
          <div class="font-mono text-xs text-cyan-300">${esc(i.rule_id)}</div>
          <div class="text-sm text-slate-300 mt-0.5">${esc(i.title)}</div>
          <div class="font-mono text-xs text-slate-400 mt-1 break-all">${esc(locationText(i))}</div>
        </td>
        <td class="px-4 py-3 align-top whitespace-nowrap text-slate-300">${esc(i.algorithm)}${i.origin === "dependency" ? ' <span class="badge badge-neutral">dep</span>' : ""}</td>
        <td class="px-4 py-3 align-top text-slate-300 leading-relaxed">${esc(i.recommendation)}</td>
      </tr>`,
    )
    .join("");
  $("report-footer").textContent = `${report.files_scanned} files scanned · ${report.files_skipped} skipped · ${report.summary.suppressed} suppressed`;
  const s = report.summary;
  const total = s.critical + s.high + s.medium + s.low + s.info;
  const target = report.target.root ?? report.target.host;
  $("report-meta").textContent =
    `${target} · ${items.length === total ? `${total} findings` : `${items.length} of ${total} findings`} · ${report.files_scanned} files`;

  // The disclosure must say when it is narrowing the table.
  const boxes = Array.from(document.querySelectorAll<HTMLInputElement>("[data-cat]"));
  const on = boxes.filter((b) => b.checked).length;
  $("category-summary-label").textContent = on === boxes.length ? "Categories" : `Categories · ${on}/${boxes.length}`;
  $("category-summary-label").classList.toggle("text-cyan-300", on !== boxes.length);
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
      <li class="rounded-xl border border-slate-800 bg-slate-900/40 hover:border-slate-600 transition-colors duration-150 p-5 flex gap-4 items-start">
        <div class="shrink-0 h-8 w-8 rounded-lg bg-slate-800/60 flex items-center justify-center text-sm font-semibold text-slate-400">${index + 1}</div>
        <div class="flex-1 min-w-0">
          <p class="text-base font-medium text-white">${esc(g.item.title)}</p>
          <div class="flex items-center gap-2 flex-wrap mt-1.5">${pBadge}<span class="badge badge-neutral font-mono normal-case tracking-normal">${esc(g.item.rule_id)}</span><span class="badge badge-neutral">${g.count} detection${g.count > 1 ? "s" : ""}</span></div>
          <p class="text-sm text-slate-300 mt-2.5">Migrate to <span class="font-mono text-cyan-300 font-medium">${esc(g.item.migration)}</span></p>
          <p class="text-xs text-slate-500 mt-1.5 leading-relaxed">${esc(g.item.recommendation)}</p>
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
