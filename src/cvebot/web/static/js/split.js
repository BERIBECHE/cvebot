// Liste et fiche côte à côte : registre des lignes, sélection, aperçu, clavier (structure de la maquette A)
import { h, icon, plural } from "./dom.js";
import { S } from "./store.js";
import { mark } from "./marks.js";
import * as detail from "./detail.js";

export const wide = matchMedia("(min-width:900px)");
export const entries = new Map(); // clé de ligne -> { ids, at, product, group, unit }
export const opened = new Set();  // lignes dépliées
let selected = null;              // { key, at }
let box = null;
let head = null;

export function layout(root, tools, body) {
  entries.clear();
  box = h("section", { id: "inspector", "aria-label": "Fiche de la faille sélectionnée" });
  head = tools;
  root.append(h("div", { class: "split" },
    h("section", { class: "queue", "aria-label": "Liste" }, tools, h("div", { class: "rows", id: "rows", "data-scroll": "" }, body)),
    box));
}

// Une ligne : la case à part, un lien qui couvre tout, le bouton de dépliage par-dessus.
export function item({ key, ids, at = 0, id, level, product, group, sub, label, mark: m, title, subtitle, cells, check, count, tip }) {
  const first = id || ids[0];
  entries.set(key, { ids, at: Math.max(0, at), product: product || title, group });
  const open = opened.has(key);
  return h("li", { class: `row${sub ? " sub" : ""}${group ? " group" : ""}`, "data-id": group ? null : first, "data-key": key, title: tip },
    h("a", { class: "open", onfocus: (e) => { if (wide.matches && e.target.matches(":focus-visible") && selected?.key !== key) select(key); }, href: `#/cve/${first}`, id: `row-${group ? key : first}`, "data-row": first, "data-entry": key, "aria-label": label,
      onclick: (e) => {
        if (e.metaKey || e.ctrlKey || e.shiftKey || !wide.matches) { detail.setContext(entries.get(key)); return; }
        if (selected?.key === key) { detail.setContext({ ...entries.get(key), at: selected.at }); e.preventDefault(); location.hash = `#/cve/${currentId()}`; return; }
        e.preventDefault();
        select(key);
      } }),
    h("div", { class: "layout" },
      h("div", { class: "identity" }, check || h("span", { class: "pick" }), m ? mark(m) : h("span", { class: "mark" }),
        h("div", { class: "names" }, h("span", { class: "name" }, title), h("span", { class: "subtitle" }, subtitle))),
      count ? h("button", { class: "amount expand", id: `open-${key}`, "aria-expanded": String(open), "aria-label": `${open ? "Replier" : "Déplier"} ${count.label}`,
        onclick: () => { if (open) opened.delete(key); else opened.add(key); S.redraw(); } }, count.n, icon(open ? "down" : "right")) : cells[0],
      count ? cells : cells.slice(1),
      h("span", { class: "go" }, icon("right"))));
}

const entry = () => entries.get(selected?.key);
export const currentId = () => entry()?.ids[selected.at];
export const currentContext = () => entry() && { ...entry(), at: selected.at };

export function select(key, at) {
  const e = entries.get(key);
  if (!e) return;
  selected = { key, at: at ?? e.at };
  mirror(true);
}

// L’ancien aperçu est remis en place après un réaffichage
export const adopt = (el) => { box = el; };

// Après chaque affichage : garde la sélection, sinon prend la première ligne
export function mirror(changed = false) {
  if (!box?.isConnected) return;
  if (!entries.has(selected?.key)) {
    const first = entries.keys().next().value;
    selected = first ? { key: first, at: entries.get(first).at } : null;
  }
  const e = entry();
  if (e) selected.at = Math.min(selected.at, e.ids.length - 1);
  for (const a of document.querySelectorAll("[data-entry]")) {
    const on = wide.matches && a.dataset.entry === selected?.key;
    if (a.classList.contains("open")) a.parentElement.classList.toggle("selected", on);
    if (on) a.setAttribute("aria-current", "true"); else a.removeAttribute("aria-current");
  }
  detail.preview(wide.matches ? box : null, e && { ...e, at: selected.at }, changed);
}

export function step(delta) {
  const e = entry();
  if (!e || !e.ids[selected.at + delta]) return;
  selected.at += delta;
  const pagerFocused = box?.contains(document.activeElement);
  mirror(true);
  if (pagerFocused && !box.contains(document.activeElement)) box.querySelector("[data-step]:not(:disabled)")?.focus({ preventScroll: true });
}

// j / k et flèches : ligne suivante ou précédente
export function move(delta) {
  const links = [...document.querySelectorAll("#rows a.open")];
  if (!links.length) return;
  let at = links.indexOf(document.activeElement);
  if (at < 0) at = links.findIndex((a) => a.dataset.entry === selected?.key);
  const next = links[Math.max(0, Math.min(links.length - 1, at + delta))] || links[0];
  select(next.dataset.entry);
  next.focus({ preventScroll: true });
  next.scrollIntoView({ block: "nearest" });
}

export const pager = (at, n) => h("div", { class: "pager" },
  h("button", { class: "glyph", id: "pv-prev", "data-step": -1, disabled: at === 0, "aria-label": "Faille précédente du logiciel", onclick: () => step(-1) }, icon("left")),
  h("span", { class: "position" }, `${at + 1} / ${n}`, h("span", { class: "sr-only" }, ` ${plural(n, "faille")}`)),
  h("button", { class: "glyph", id: "pv-next", "data-step": 1, disabled: at === n - 1, "aria-label": "Faille suivante du logiciel", onclick: () => step(1) }, icon("right")));

// Enregistre une entrée sans ligne (cadran)
export const register = (key, e) => entries.set(key, { at: 0, ...e });
export const pick = (key) => {
  if (!wide.matches) { detail.setContext(entries.get(key)); location.hash = `#/cve/${entries.get(key).ids[0]}`; } else select(key);
};
export const currentKey = () => selected?.key;
