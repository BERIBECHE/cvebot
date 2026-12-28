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
  mark: "M4 4h16v16H4zM8 8h8M8 12h5M8 16h8",
  todo: "M4 6h2M4 12h2M4 18h2M10 6h10M10 12h10M10 18h6",
  search: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14M16 16l5 5",
  trends: "M4 20V11M10 20V4M16 20v-6M22 20H2",
  watch: "M12 5C6 5 2 12 2 12s4 7 10 7 10-7 10-7-4-7-10-7M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6",
  health: "M2 12h5l3-8 4 16 3-8h5",
  theme: "M12 3a9 9 0 1 0 0 18V3",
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
