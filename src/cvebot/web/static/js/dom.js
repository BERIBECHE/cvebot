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
  mark: "M21.75 12a9.75 9.75 0 1 1-7-9.36M17 12a5 5 0 1 1-5-5M12 12l8.4-8.4M13 12a1 1 0 1 1-2 0 1 1 0 1 1 2 0",
  todo: "M3 13l3-9h12l3 9v6a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1zM3 13h5l2 3h4l2-3h5",
  play: "M6 4a1 1 0 0 1 1.5-.85l13 8a1 1 0 0 1 0 1.7l-13 8A1 1 0 0 1 6 20z",
  check: "m4 12 5 5L20 6",
  bell: "M3 3l18 18M6 6a7 7 0 0 0-1 4v3l-2 4h14M10 20q2 3 4 0M10 4a7 7 0 0 1 9 6v3M12 2v2",
  remote: "M12 2a10 10 0 1 0 0 20 10 10 0 1 0 0-20M2 12h20M12 2c-5 5-5 15 0 20 5-5 5-15 0-20",
  patch: "m3 14 11-11q2-2 4 0l3 3q2 2 0 4L10 21q-2 2-4 0l-3-3q-2-2 0-4M7 10l7 7M10 7l7 7",
  map: "M3 4h7v7H3zM14 4h7v7h-7zM3 15h7v6H3zM14 15h7v6h-7z",
  clock: "M12 3a9 9 0 1 0 0 18 9 9 0 1 0 0-18M12 7v5l3 2",
  keyboard: "M2 5h20v14H2zM6 9h.1M10 9h.1M14 9h.1M18 9h.1M6 12h.1M10 12h.1M14 12h.1M18 12h.1M8 15h8",
  search: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14M16 16l5 5",
  trends: "M3 4v16h18M6 14l5-6 4 4 6-7M17 5h4v4",
  watch: "M12 5C6 5 2 12 2 12s4 7 10 7 10-7 10-7-4-7-10-7M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6",
  health: "M2 12h5l3-8 4 16 3-8h5",
  theme: "M12 3a9 9 0 1 0 0 18V3",
  copy: "M9 8h11v13H9zM15 8V3H4v13h5",
  close: "M5 5l14 14M19 5L5 19",
  chevron: "M9 5l7 7-7 7",
  out: "M14 4h6v6M20 4l-9 9M18 14v6H4V6h6",
  logout: "M10 4H4v16h6M9 12h12M17 8l4 4-4 4",
};
export const icon = (name) => s("svg", { viewBox: "0 0 24 24", class: "icon", "aria-hidden": "true" }, s("path", { d: ICONS[name] }));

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
    undo && h("button", { onclick: () => { el.remove(); undo(); } }, "Annuler"),
    h("button", { class: "ghost", "aria-label": "Fermer le message", onclick: () => el.remove() }, icon("close")));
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
      h("div", { class: "actions" }, choices.map(([label, value, cls]) =>
        h("button", { class: cls, onclick: () => { result = value; dlg.close(); } }, label)),
      h("button", { class: "ghost", onclick: () => dlg.close() }, choices.length ? "Annuler" : "Fermer")));
    document.body.append(dlg);
    dlg.showModal();
  });
}
