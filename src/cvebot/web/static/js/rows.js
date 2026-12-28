// Ligne de faille, sélection et actions : communs à « À traiter » et « Explorer »
import { h, ask, age, name, score, plural, LEVELS } from "./dom.js";
import { S, act, countLabel } from "./store.js";

export const selection = new Set();
let bar = null;

export const sev = (level) => h("span", { class: `sev l${level}` }, LEVELS[level]);

export async function markDone(ids, what = "") {
  if (!ids.length) return;
  if (ids.length > 10 && !(await ask(`Marquer ${countLabel(ids)} comme traitées ?`,
    h("p", {}, what || "Elles sortiront de la liste à traiter et du Top 3 du digest."), [["Marquer traitées", true, "primary"]]))) return;
  clear();
  act("done", ids, null, `${countLabel(ids)} ${ids.length > 1 ? "traitées" : "traitée"}`);
}

export async function mute(targets, what) {
  if (!targets.length) return;
  const days = await ask(`Mettre en sourdine ${what || countLabel(targets)}`,
    h("p", {}, "Plus d'alerte pendant cette durée, même si la situation s'aggrave."),
    [["7 jours", 7], ["30 jours", 30], ["90 jours", 90]]);
  if (!days) return;
  clear();
  act("mute", targets, days, `Sourdine de ${days} jours`);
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
  bar.hidden = !ids.length;
  bar.replaceChildren(h("strong", {}, plural(ids.length, "sélectionnée")),
    h("button", { class: "primary", onclick: () => markDone(ids) }, "Traité"),
    h("button", { onclick: () => mute(ids) }, "Sourdine"),
    h("button", { class: "ghost", onclick: clear }, "Désélectionner"));
}

export function toggle(ids, on) {
  ids.forEach((id) => (on ? selection.add(id) : selection.delete(id)));
  document.querySelectorAll("input[data-sel]").forEach((i) => { i.checked = selection.has(i.dataset.sel); });
  drawBar();
}

// « … (échéance CISA : 2026-12-19) » : la date est sortie de la phrase pour se voir
export const DUE = /\s*\(échéance CISA : (\d{4}-\d{2}-\d{2})\)/;
function dueChip(date) {
  const days = Math.round((new Date(`${date}T23:59:59`) - Date.now()) / 864e5);
  const when = new Date(date).toLocaleDateString("fr-FR", { day: "numeric", month: "short" });
  return h("strong", { class: days < 0 ? "due late" : "due" }, days < 0 ? `Échéance CISA dépassée (${when})` : `À corriger avant le ${when}`);
}

export function row(c, { fix = true, kev = true } = {}) {
  const due = c.fix.match(DUE)?.[1];
  const muted = S.view.isMuted(c);
  const can = S.view.canAct;
  return h("li", { class: `row l${c.level}`, "data-id": c.id },
    can && h("label", { class: "pick" }, h("input", { type: "checkbox", id: `sel-${c.id}`, "data-sel": c.id, checked: selection.has(c.id),
      "aria-label": `Sélectionner ${c.id}`, onchange: (e) => toggle([c.id], e.target.checked) })),
    h("span", { class: "cvss" }, h("b", {}, score(c.cvss)), sev(c.level)),
    h("div", { class: "what" },
      h("a", { href: `#/cve/${c.id}`, id: `row-${c.id}`, "data-row": c.id }, h("span", { class: "title" }, name(c), c.impact && ` : ${c.impact}`)),
      h("p", { class: "meta" }, h("code", {}, c.id),
        c.kev && kev && h("strong", { class: "kev" }, "Exploitée"),
        due && !c.handled_at && dueChip(due),
        c.remote && h("span", {}, "à distance, sans compte"),
        h("span", {}, age(c.ts)),
        c.handled_at && h("span", { class: "state" }, "Traitée"),
        muted && h("span", { class: "state" }, "En sourdine"),
        c.pending && h("span", { class: "state wait" }, "en attente du bot")),
      fix && c.fix && h("p", { class: "fix" }, c.fix.replace(DUE, ""))),
    can && h("div", { class: "rowacts" },
      c.handled_at
        ? h("button", { onclick: () => act("undo", [c.id], null, `${c.id} de nouveau à traiter`) }, "Rouvrir")
        : h("button", { onclick: () => markDone([c.id]), "aria-label": `Marquer ${c.id} comme traitée` }, "Traité"),
      c.muted_until && muted
        ? h("button", { onclick: () => act("unmute", [c.id], null, "Sourdine levée", ["mute", 7]) }, "Réactiver")
        : h("button", { class: "ghost", onclick: () => mute([c.id], c.id), "aria-label": `Mettre ${c.id} en sourdine` }, "Sourdine")));
}
