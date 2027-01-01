// Construction du DOM : le texte passe toujours par des nœuds texte, jamais par du HTML
const SVG = "http://www.w3.org/2000/svg";

function build(el, props, children) {
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "vars") for (const [n, x] of Object.entries(v)) el.style.setProperty(n, x);
    else if (k in el && !(el instanceof SVGElement) && ["value", "checked", "disabled", "hidden", "open"].includes(k)) el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  return add(el, ...children);
}
export function add(el, ...children) {
  el.append(...children.flat(4).filter((c) => c != null && c !== false).map((c) => (c instanceof Node ? c : String(c))));
  return el;
}
export const h = (tag, props, ...children) => build(document.createElement(tag), props, children);
export const s = (tag, props, ...children) => build(document.createElementNS(SVG, tag), props, children);

const ICONS = {
  search: "M17.5 10.5a7 7 0 1 1-14 0 7 7 0 1 1 14 0ZM16 16l5 5",
  sun: "M17 12a5 5 0 1 1-10 0 5 5 0 0 1 10 0ZM12 1v2m0 18v2M1 12h2m18 0h2M4.2 4.2l1.5 1.5m12.6 12.6 1.5 1.5m0-15.6-1.5 1.5M5.7 18.3l-1.5 1.5",
  moon: "M21 13A9 9 0 0 1 11 3a9 9 0 1 0 10 10Z",
  menu: "M3 6h18M3 12h18M3 18h18",
  down: "m6 9 6 6 6-6", right: "m9 6 6 6-6 6", left: "m15 6-6 6 6 6",
  back: "M21 12H3m8-8-8 8 8 8",
  check: "m4 12 5 5L20 6", close: "M5 5l14 14M5 19 19 5",
  expand: "M14 4h6v6M20 4l-7 7m-3 9H4v-6m0 6 7-7",
  copy: "M9 8h10q1 0 1 1v11q0 1-1 1H9q-1 0-1-1V9q0-1 1-1Zm6-4H5q-1 0-1 1v10",
  out: "M6 18 18 6M7 6h11v11",
  play: "M6 4.6q0-1.3 1.2-.6L20 11.4q1 .6 0 1.2L7.2 20q-1.2.7-1.2-.6Z",
};
export const icon = (name) => s("svg", { viewBox: "0 0 24 24", class: `icon i-${name}`, "aria-hidden": "true" }, s("path", { d: ICONS[name] }));

export const plural = (n, one, many = one + "s") => `${n.toLocaleString("fr-FR")} ${n > 1 ? many : one}`;
export const LEVELS = { 3: "Critique", 2: "Haute", 1: "Moyenne" };
export const name = (c) => c.label || c.products[0] || "Produit non identifié";
export const score = (n) => (n == null ? "–" : n.toLocaleString("fr-FR", { minimumFractionDigits: 1, maximumFractionDigits: 1 }));
export const percent = (n) => (n == null ? "inconnue" : n < 0.01 ? "moins de 1 %" : `${Math.round(n * 100)} %`);
export function age(iso) {
  if (!iso) return "jamais";
  const min = Math.max(0, Math.round((Date.now() - new Date(iso)) / 60000));
  if (min < 1) return "à l'instant";
  if (min < 60) return `il y a ${min} min`;
  if (min < 48 * 60) return `il y a ${Math.round(min / 60)} h`;
  return `il y a ${Math.round(min / 1440)} j`;
}
export const day = (iso) => (iso ? new Date(iso).toLocaleDateString("fr-FR", { day: "numeric", month: "short", year: "numeric" }) : "inconnue");
export const plain = (t) => t.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();

export function link(url, label) {
  let ok = false;
  try { ok = ["http:", "https:"].includes(new URL(url).protocol); } catch { /* adresse illisible */ }
  return ok ? h("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, label, icon("out")) : h("span", {}, label);
}

export function toast(message, undo) {
  const box = document.getElementById("toasts");
  const el = h("div", { class: "toast" }, h("span", {}, message),
    undo && h("button", { class: "plain undo", onclick: () => { el.remove(); undo(); } }, "Annuler"),
    h("button", { class: "glyph", "aria-label": "Fermer le message", onclick: () => el.remove() }, icon("close")));
  while (box.children.length > 2) box.firstChild.remove();
  box.append(el);
  let timer = setTimeout(() => el.remove(), undo ? 12000 : 7000);
  const hold = () => clearTimeout(timer);
  const release = () => { hold(); timer = setTimeout(() => el.remove(), 5000); };
  for (const [ev, fn] of [["mouseenter", hold], ["focusin", hold], ["mouseleave", release], ["focusout", release]]) el.addEventListener(ev, fn);
}

// Fenêtre modale native (le navigateur gère le focus et Échap). Résout la valeur choisie, ou null.
export function ask(title, body, choices) {
  return new Promise((resolve) => {
    let result = null;
    const dlg = h("dialog", { "aria-labelledby": "dlg-title", onclose: () => { dlg.remove(); resolve(result); } },
      h("h2", { id: "dlg-title" }, title), body,
      h("div", { class: "dialog-actions" }, choices.map(([label, value, cls]) =>
        h("button", { class: cls === "primary" || cls === "danger" ? cls : "control", onclick: () => { result = value; dlg.close(); } }, label)),
      h("button", { class: "plain", onclick: () => dlg.close() }, choices.length ? "Annuler" : "Fermer")));
    document.body.append(dlg);
    dlg.showModal();
  });
}
