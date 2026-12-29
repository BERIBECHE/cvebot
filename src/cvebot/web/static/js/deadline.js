// Échéances CISA des failles exploitées : la date est lue dans la phrase du correctif
import { h, icon, plural } from "./dom.js";

// « … (échéance CISA : 2026-12-19) » : la date est sortie de la phrase pour se voir
export const DUE = /\s*\(échéance CISA : (\d{4}-\d{2}-\d{2})\)/;
export const dueOf = (c) => c.fix.match(DUE)?.[1];
const midnight = (d) => new Date(d.getFullYear(), d.getMonth(), d.getDate());
const parse = (date) => new Date(`${date}T00:00:00`);
export const daysLeft = (date) => Math.round((parse(date) - midnight(new Date())) / 864e5);
const short = (d) => d.toLocaleDateString("fr-FR", { day: "numeric", month: "short" });

export function dueChip(date) {
  const n = daysLeft(date);
  const text = n < 0 ? `CISA : ${-n} j de retard` : n === 0 ? "CISA : aujourd'hui" : n === 1 ? "CISA : demain" : `CISA : avant le ${short(parse(date))}`;
  return h("strong", { class: `due${n < 0 ? " late" : n < 8 ? " soon" : ""}`, title: `Échéance fixée par la CISA : ${short(parse(date))}` }, icon("clock"), text);
}

export const BUCKETS = {
  late: ["en retard", (c) => dueOf(c) && daysLeft(dueOf(c)) < 0],
  soon: ["dans les 7 jours", (c) => dueOf(c) && daysLeft(dueOf(c)) >= 0 && daysLeft(dueOf(c)) < 8],
  later: ["plus tard", (c) => dueOf(c) && daysLeft(dueOf(c)) >= 8],
  none: ["sans date", (c) => !dueOf(c)],
};

// La plus ancienne échéance d'abord, puis l'ordre du bot (gravité, distance, CVSS)
export const byDeadline = (list) => [...list].sort((a, b) => (dueOf(a) || "9").localeCompare(dueOf(b) || "9"));

// Frise à l'échelle des jours. Au-delà de trois semaines, les failles se rangent au bord.
export function deadlines(list, active, set) {
  const dated = list.filter(dueOf);
  if (dated.length < 3 && !active) return null; // une ou deux dates : la mention sur la ligne suffit
  const left = dated.map((c) => daysLeft(dueOf(c)));
  let from = Math.max(-21, Math.min(0, ...left));
  let to = Math.min(21, Math.max(1, ...left));
  if (to - from < 14) { from = Math.min(from, -7); to = Math.max(to, 7); }
  const days = Array.from({ length: to - from + 1 }, (_, i) => ({ n: from + i, items: [] }));
  dated.forEach((c, i) => days[Math.min(to, Math.max(from, left[i])) - from].items.push(c));
  const date = (n) => { const d = midnight(new Date()); d.setDate(d.getDate() + n); return d; };
  return h("div", { class: "deadlines" },
    h("div", { class: "rail-days", "aria-hidden": "true", vars: { "--n": days.length } }, days.map(({ n, items }, i) =>
      h("div", { class: `d${n !== 0 && i > 0 && (days[i - 1].items.length || days[i - 1].n === 0) ? " near" : ""}${n < 0 ? " past" : n === 0 ? " today" : ""}${n === 0 && -from > (to - from) / 2 ? " end" : ""}`,
        title: items.length ? `${short(date(n))} : ${plural(items.length, "échéance")}` : null },
      h("span", { class: "matrix" }, items.map((c) => h("i", { class: `l${c.level} hit` }))),
      h("small", {}, n === 0 || items.length ? date(n).getDate() : ""),
      n === 0 && h("em", {}, "Aujourd'hui")))),
    h("div", { class: "due-filter", role: "group", "aria-label": "Échéance CISA" }, Object.entries(BUCKETS).map(([key, [label, fn]]) => {
      const n = list.filter(fn).length;
      return (n > 0 || active === key) && h("button", { id: `due-${key}`, "aria-pressed": String(active === key), onclick: () => set("due", active === key ? "" : key) }, h("b", {}, n), label);
    })));
}
