// Lignes de faille, sélection multiple et actions : communs à « À traiter » et « Explorer »
import { h, icon, ask, age, name, score, plural, percent, LEVELS } from "./dom.js";
import { S, act, countLabel } from "./store.js";
import { DUE, dueOf, daysLeft, shortDate } from "./deadline.js";
import { isNew } from "./visit.js";
import { item } from "./split.js";

export const selection = new Set();
let bar = null;

export const sev = (level) => h("span", { class: `sev l${level}` }, LEVELS[level]);

export async function markDone(ids, what = "") {
  if (!ids.length) return false;
  if (ids.length > 10 && !(await ask(`Marquer ${countLabel(ids)} comme traitées ?`,
    h("p", {}, what || "Elles sortiront de la liste à traiter et du Top 3 du digest."), [["Marquer traitées", true, "primary"]]))) return false;
  clear();
  act("done", ids, null, `${countLabel(ids)} ${ids.length > 1 ? "traitées" : "traitée"}`);
  return true;
}

export async function mute(targets, what) {
  if (!targets.length) return false;
  const days = await ask(`Mettre en sourdine ${what || countLabel(targets)}`,
    h("p", {}, "Plus d'alerte pendant cette durée, même si la situation s'aggrave."),
    [["7 jours", 7], ["30 jours", 30], ["90 jours", 90]]);
  if (!days) return false;
  clear();
  act("mute", targets, days, `Sourdine de ${days} jours`);
  return true;
}

export function clear() {
  selection.clear();
  document.querySelectorAll("input[data-sel]").forEach((i) => { i.checked = false; });
  drawBar();
}

export function selectionBar() {
  bar = h("div", { class: "selbar", role: "region", "aria-label": "Sélection" });
  drawBar();
  return bar;
}

function drawBar() {
  if (!bar) return;
  const ids = [...selection];
  const all = document.getElementById("all-visible");
  if (all) {
    const n = document.querySelectorAll("input[data-sel]").length;
    all.indeterminate = ids.length > 0 && ids.length < n;
    all.checked = ids.length > 0 && ids.length === n;
  }
  bar.hidden = !ids.length;
  bar.closest(".queue")?.classList.toggle("selecting", ids.length > 0);
  bar.replaceChildren(h("strong", {}, plural(ids.length, "sélectionnée")),
    h("button", { id: "batch-done", class: "primary", onclick: () => markDone(ids) }, icon("check"), "Traité"),
    h("button", { id: "batch-mute", class: "control", onclick: () => mute(ids) }, "Sourdine"),
    h("button", { id: "batch-clear", class: "glyph", onclick: clear, "aria-label": "Désélectionner", title: "Désélectionner" }, icon("close")));
}

export function toggle(ids, on) {
  ids.forEach((id) => (on ? selection.add(id) : selection.delete(id)));
  document.querySelectorAll("input[data-sel]").forEach((i) => { i.checked = selection.has(i.dataset.sel); });
  drawBar();
}

// Phrase passe-partout de la CISA : dite une fois, pas sur chaque ligne
export const GENERIC = /^Appliquer le correctif de l'éditeur, ou cesser/;

export const dueCell = (date) => {
  if (!date) return h("span", { class: "due muted" }, "–");
  const n = daysLeft(date);
  return h("span", { class: `due${n < 0 ? " late" : ""}`, title: n < 0 ? `Échéance CISA dépassée de ${plural(-n, "jour")}` : "Échéance CISA" },
    shortDate(date), n < 0 && h("span", { class: "sr-only" }, ", dépassée"));
};

export const epssCell = (v) => h("span", { class: "chance", title: "Probabilité d’exploitation dans les 30 jours (EPSS)" },
  v == null ? "–" : [h("span", { class: "meter", "aria-hidden": "true" }, Array.from({ length: 12 }, (_, i) => h("i", { class: i < Math.round(v * 12) ? "lit" : null }))), percent(v)]);

// Ligne d'une faille. `variant` : colonnes de « À traiter » (échéance) ou d'« Explorer » (publication).
export function row(c, { key = `c:${c.id}`, ids = [c.id], variant = "todo", sub = false } = {}) {
  const due = dueOf(c);
  const muted = S.view.isMuted(c);
  const fix = c.fix.replace(DUE, "");
  const states = [c.kev && h("b", { class: "alarm" }, "Exploitée"), c.handled_at && "Traitée", muted && "En sourdine",
    c.pending && "En attente du bot", isNew(c) && "Nouvelle", c.remote && "À distance"].filter(Boolean);
  return item({
    key, ids, at: ids.indexOf(c.id), id: c.id, level: c.level, sub,
    label: `${name(c)}, ${c.id}, ${LEVELS[c.level]}`,
    mark: !sub && name(c),
    title: sub ? (c.impact || "Vulnérabilité") : name(c),
    subtitle: [h("code", {}, c.id), !sub && c.impact && h("span", { class: "impact" }, c.impact), states.map((x) => h("span", {}, x))],
    tip: fix && !GENERIC.test(fix) ? fix : null,
    check: S.view.canAct && h("label", { class: "pick" }, h("input", { type: "checkbox", id: `sel-${c.id}`, "data-sel": c.id, checked: selection.has(c.id),
      "aria-label": `Sélectionner ${c.id}`, onchange: (e) => toggle([c.id], e.target.checked) })),
    cells: variant === "explorer"
      ? [h("span", { class: "amount", title: "Score CVSS" }, score(c.cvss)), epssCell(c.epss), h("span", { class: "due", title: `Signalée ${age(c.ts)}` }, c.ts ? shortDate(c.ts.slice(0, 10)) : "–")]
      : [h("span", { class: "amount", title: "Score CVSS" }, score(c.cvss)), epssCell(c.epss), dueCell(due)],
  });
}
