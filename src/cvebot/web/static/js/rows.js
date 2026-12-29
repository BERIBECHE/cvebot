// Ligne de faille, sélection et actions : communs à « À traiter » et « Explorer »
import { h, icon, ask, age, name, score, plural, LEVELS } from "./dom.js";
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
  const all = document.getElementById("all-visible");
  if (all) {
    const n = document.querySelectorAll("input[data-sel]").length;
    all.indeterminate = ids.length > 0 && ids.length < n;
    all.checked = ids.length > 0 && ids.length === n;
  }
  bar.hidden = !ids.length;
  bar.replaceChildren(h("strong", {}, plural(ids.length, "sélectionnée")),
    h("button", { id:"batch-done", class: "primary", onclick: () => markDone(ids) }, icon("check"), "Traité"),
    h("button", { id:"batch-mute", onclick: () => mute(ids) }, icon("bell"), "Sourdine"),
    h("button", { id:"batch-clear", class: "ghost", onclick: clear, "aria-label":"Désélectionner", title:"Désélectionner" }, icon("close")));
}

export function toggle(ids, on) {
  ids.forEach((id) => (on ? selection.add(id) : selection.delete(id)));
  document.querySelectorAll("input[data-sel]").forEach((i) => { i.checked = selection.has(i.dataset.sel); });
  drawBar();
}

// « … (échéance CISA : 2026-12-19) » : la date est sortie de la phrase pour se voir
export const DUE = /\s*\(échéance CISA : (\d{4}-\d{2}-\d{2})\)/;
function dueChip(date) {
  const late = new Date(`${date}T23:59:59`) < new Date();
  const when = new Date(date).toLocaleDateString("fr-FR", { day: "numeric", month: "short" });
  return h("strong", { class: late ? "due late" : "due" }, icon("clock"), late ? `CISA : retard depuis le ${when}` : `CISA : avant le ${when}`);
}

export function row(c, { fix = true, kev = true } = {}) {
  const due = c.fix.match(DUE)?.[1];
  const muted = S.view.isMuted(c);
  const can = S.view.canAct;
  const action = fix && c.fix.replace(DUE, "");
  return h("li", { class: `row l${c.level}`, "data-id": c.id },
    can && h("label", { class: "pick" }, h("input", { type: "checkbox", id: `sel-${c.id}`, "data-sel": c.id, checked: selection.has(c.id),
      "aria-label": `Sélectionner ${c.id}`, onchange: (e) => toggle([c.id], e.target.checked) })),
    h("span", { class: "cvss", title:"Score CVSS" }, h("b", {}, score(c.cvss)), sev(c.level)),
    h("div", { class: "what" },
      h("a", { href: `#/cve/${c.id}`, id: `row-${c.id}`, "data-row": c.id }, h("span", { class: "title" }, name(c)), " ", c.impact && h("span", {class:"impact"}, c.impact)),
      h("p", { class: "meta" }, h("code", {}, c.id),
        c.kev && kev && h("strong", { class: "kev" }, "Exploitée"),
        due && !c.handled_at && dueChip(due),
        c.remote && h("span", {}, icon("remote"), "À distance sans compte"),
        h("span", {}, age(c.ts)),
        c.handled_at && h("span", { class: "state" }, "Traitée"),
        muted && h("span", { class: "state" }, "En sourdine"),
        c.pending && h("span", { class: "state wait" }, "en attente du bot")),
      action && (action.length > 78
        ? h("details", { class:"fix", id:`fix-${c.id}` }, h("summary", { id:`summary-${c.id}` }, "Correctif recommandé"), h("p", {}, action))
        : h("p", { class:"fix" }, icon("patch"), action))),
    can && h("div", { class: "rowacts" },
      c.handled_at
        ? h("button", { id:`done-${c.id}`, onclick: () => act("undo", [c.id], null, `${c.id} de nouveau à traiter`) }, "Rouvrir")
        : h("button", { id:`done-${c.id}`, class:"done", title:"Marquer comme traitée", onclick: () => markDone([c.id]), "aria-label": `Marquer ${c.id} comme traitée` }, icon("check"), h("span", {}, "Traité")),
      c.muted_until && muted
        ? h("button", { id:`mute-${c.id}`, onclick: () => act("unmute", [c.id], null, "Sourdine levée", ["mute", 7]) }, "Réactiver")
        : h("button", { id:`mute-${c.id}`, class: "ghost silence", title:"Mettre en sourdine", onclick: () => mute([c.id], c.id), "aria-label": `Mettre ${c.id} en sourdine` }, icon("bell"), h("span", {}, "Sourdine"))));
}
