// À traiter : les failles exploitées d'abord, puis une « tournée » par produit
import { add, h, icon, name, plural, score } from "../dom.js";
import { S } from "../store.js";
import { markDone, mute, row, selectionBar } from "../rows.js";

const opened = new Set();
const more = new Map();
const STEP = 15;
let remoteOnly = false;

// Une barre par faille : hauteur = CVSS, couleur = gravité
const strip = (items) => h("span", { class: "strip", "aria-hidden": "true" },
  items.slice(0, 60).map((c) => h("i", { class: `l${c.level}`, vars: { "--h": `${Math.max(15, (c.cvss || 3) * 10)}%` } })));

function groups(items) {
  const map = new Map();
  for (const c of items) {
    const key = c.products[0] || name(c);
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(c);
  }
  const weight = (l) => [Math.max(...l.map((c) => c.level)), l.filter((c) => c.remote).length, l.length];
  return [...map].map(([key, list]) => ({ key, list, w: weight(list) }))
    .sort((a, b) => b.w[0] - a.w[0] || b.w[1] - a.w[1] || b.w[2] - a.w[2] || a.key.localeCompare(b.key));
}

function mainFix(list) {
  const count = new Map();
  for (const c of list) if (c.fix) count.set(c.fix, (count.get(c.fix) || 0) + 1);
  const [best] = [...count].sort((a, b) => b[1] - a[1]);
  if (!best) return "Pas de version corrigée connue : ouvre les fiches pour l'avis de l'éditeur.";
  if (best[1] === list.length) return best[0];
  if (best[1] < 2 || best[1] < list.length / 4) return "Correctifs différents selon la faille : déplie pour les voir.";
  return `${best[0]} : règle ${best[1]} failles sur ${list.length}`;
}

function group({ key, list }, redraw) {
  const open = opened.has(key);
  const shown = more.get(key) || STEP;
  const ids = list.map((c) => c.id);
  const remote = list.filter((c) => c.remote).length;
  const id = `g-${key.replace(/[^\w]+/g, "-")}`;
  return h("section", { class: "group" },
    h("div", { class: "ghead" },
      h("h3", {}, h("button", { id, class: "gtoggle", "aria-expanded": String(open), "aria-controls": `${id}-l`, onclick: () => {
        if (open) opened.delete(key); else opened.add(key);
        redraw();
      } }, icon("chevron"), h("span", { class: "gname" }, key),
      h("span", { class: "gcount" }, plural(list.length, "faille"), remote > 0 && `, dont ${remote} à distance sans compte`))),
      strip(list),
      h("span", { class: "gmax" }, "max ", h("b", {}, score(Math.max(...list.map((c) => c.cvss || 0))))),
      S.view.canAct && h("div", { class: "rowacts" },
        h("button", { onclick: () => markDone(ids, `Tout ce qui concerne ${key} sortira de la liste à traiter.`), "aria-label": `Marquer tout ${key} comme traité` }, "Tout traité"),
        h("button", { class: "ghost", onclick: () => mute(ids, `${plural(ids.length, "faille")} de ${key}`), "aria-label": `Mettre les failles de ${key} en sourdine` }, "Sourdine"))),
    h("p", { class: "gfix" }, mainFix(list)),
    open && h("div", { id: `${id}-l` }, h("ul", { class: "rows" }, list.slice(0, shown).map((c) => row(c))),
      list.length > shown && h("button", { id: `${id}-more`, class: "more", onclick: () => { more.set(key, shown + 50); redraw(); } },
        `Afficher plus (${list.length - shown} restantes)`)));
}

export function render(root) {
  const redraw = () => S.redraw();
  const all = S.view.todo;
  const items = remoteOnly ? all.filter((c) => c.remote) : all;
  const kev = items.filter((c) => c.kev);
  const gs = groups(items.filter((c) => !c.kev));
  add(root,
    h("header", { class: "phead" }, h("h1", {}, "À traiter"),
      h("p", { class: "lead" }, all.length
        ? `${plural(all.length, "faille signalée", "failles signalées")} depuis 30 jours. ${kev.length ? `Commence par ${kev.length > 1 ? `les ${kev.length} qui sont exploitées` : "celle qui est exploitée"} en ce moment.` : "Aucune n'est signalée comme exploitée."}`
        : "Rien en attente. Le bot te préviendra dès qu'une faille importante touche tes produits."),
      all.length > 0 && h("label", { class: "check" }, h("input", { type: "checkbox", id: "remote-only", checked: remoteOnly, onchange: (e) => { remoteOnly = e.target.checked; redraw(); } }),
        "Seulement les attaques à distance sans compte")),
    kev.length > 0 && h("section", { class: "urgent" }, h("h2", {}, "Exploitées en ce moment"), h("ul", { class: "rows" }, kev.map((c) => row(c, { kev: false })))),
    gs.length > 0 && h("section", {}, h("h2", {}, "Par produit"), gs.map((g) => group(g, redraw))),
    all.length > 0 && !items.length && h("p", { class: "empty" }, "Aucune faille à distance sans compte dans la liste."),
    selectionBar());
}
