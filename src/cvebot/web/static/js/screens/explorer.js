// Explorer : toutes les CVE connues du bot. Les filtres vivent dans l'adresse.
import { add, h, name, plain, plural, LEVELS } from "../dom.js";
import { S } from "../store.js";
import { row, selectionBar } from "../rows.js";

const PAGE = 100;
let shown = PAGE;
let last = "";

const SORTS = {
  recent: ["Plus récentes", (a, b) => (b.ts || "").localeCompare(a.ts || "")],
  cvss: ["CVSS le plus haut", (a, b) => (b.cvss ?? -1) - (a.cvss ?? -1)],
  epss: ["Risque d'exploitation (EPSS)", (a, b) => (b.epss ?? -1) - (a.epss ?? -1)],
  level: ["Gravité", (a, b) => b.level - a.level || (b.cvss ?? -1) - (a.cvss ?? -1)],
};
const text = (c) => (c._s ??= plain([c.id, c.label, c.products.join(" "), c.impact, c.desc].join(" ")));

function filter(p) {
  const words = plain(p.get("q") || "").split(/\s+/).filter(Boolean);
  const since = p.get("per") ? new Date(Date.now() - p.get("per") * 864e5).toISOString() : "";
  const st = p.get("st");
  return S.view.cves.filter((c) =>
    (!p.get("lvl") || c.level === +p.get("lvl")) && (!p.get("prod") || c.products.includes(p.get("prod")))
    && (!p.get("kev") || c.kev) && (!p.get("rem") || c.remote) && (!since || (c.ts || "") > since)
    && (!st || (st === "done" ? c.handled_at : st === "mute" ? S.view.isMuted(c) : S.view.todo.includes(c)))
    && words.every((w) => text(c).includes(w)))
    .sort((SORTS[p.get("sort")] || SORTS.recent)[1]);
}

// Un tableur exécute une cellule qui commence par = + - @ : on la neutralise
const cell = (v) => {
  let t = v == null ? "" : String(v);
  if (/^[=+\-@\t\r]/.test(t)) t = `'${t}`;
  return `"${t.replace(/"/g, '""')}"`;
};
function exportCsv(list) {
  const lines = [["CVE", "Gravité", "CVSS", "EPSS", "Exploitée", "À distance sans compte", "Produit", "Impact", "Correctif", "Signalée le", "Traitée le", "Description"],
    ...list.map((c) => [c.id, LEVELS[c.level], c.cvss, c.epss, c.kev ? "oui" : "non", c.remote ? "oui" : "non", name(c), c.impact, c.fix, c.ts, c.handled_at, c.desc])];
  const url = URL.createObjectURL(new Blob(["\ufeff" + lines.map((l) => l.map(cell).join(";")).join("\r\n")], { type: "text/csv;charset=utf-8" }));
  h("a", { href: url, download: `cve-${new Date().toISOString().slice(0, 10)}.csv` }).click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

export function render(root, params) {
  const p = new URLSearchParams(params);
  const results = h("div", {});
  const draw = () => {
    if (p.toString() !== last) { shown = PAGE; last = p.toString(); }
    const list = filter(p);
    const id = (p.get("q") || "").trim().toUpperCase();
    results.replaceChildren();
    add(results,
      h("div", { class: "count" }, h("p", { role: "status" }, plural(list.length, "faille")),
        list.length > 0 && h("button", { class: "ghost", onclick: () => exportCsv(list) }, "Exporter en CSV")),
      /^CVE-\d{4}-\d{4,}$/.test(id) && !S.view.byId.has(id)
        ? h("p", { class: "empty" }, `${id} n'a pas été retenue par le bot. `, h("a", { href: `#/cve/${id}` }, "Chercher sa fiche sur cve.org"))
        : !list.length && h("p", { class: "empty" }, "Aucune faille ne correspond. Retire un filtre ou change la recherche."),
      h("ul", { class: "rows" }, list.slice(0, shown).map((c) => row(c, { fix: false }))),
      list.length > shown && h("button", { id: "ex-more", class: "more", onclick: () => { shown += PAGE; draw(); } }, `Afficher plus (${(list.length - shown).toLocaleString("fr-FR")} restantes)`));
  };
  const set = (k, v) => {
    if (v) p.set(k, v); else p.delete(k);
    history.replaceState(null, "", `#/explorer${p.size ? `?${p}` : ""}`);
    draw();
  };
  const select = (k, label, options) => h("label", { class: "field" }, label,
    h("select", { id: `f-${k}`, onchange: (e) => set(k, e.target.value) }, options.map(([v, t]) => h("option", { value: v, selected: (p.get(k) || "") === v }, t))));
  const check = (k, label) => h("label", { class: "check" }, h("input", { type: "checkbox", id: `f-${k}`, checked: Boolean(p.get(k)), onchange: (e) => set(k, e.target.checked ? "1" : "") }), label);
  let timer;
  const products = [...new Set(S.view.cves.flatMap((c) => c.products))].sort((a, b) => a.localeCompare(b));
  add(root,
    h("header", { class: "phead" }, h("h1", {}, "Explorer")),
    h("form", { class: "filters", role: "search", onsubmit: (e) => e.preventDefault() },
      h("label", { class: "field wide" }, "Rechercher",
        h("input", { type: "search", id: "search", value: p.get("q") || "", placeholder: "Produit, CVE, type de faille…", autocomplete: "off",
          oninput: (e) => { clearTimeout(timer); timer = setTimeout(() => set("q", e.target.value), 120); } })),
      select("lvl", "Gravité", [["", "Toutes"], ["3", "Critique"], ["2", "Haute"], ["1", "Moyenne"]]),
      select("prod", "Produit", [["", "Tous"], ...products.map((x) => [x, x])]),
      select("per", "Période", [["", "Tout"], ["1", "24 heures"], ["7", "7 jours"], ["30", "30 jours"], ["90", "90 jours"]]),
      select("st", "Suivi", [["", "Tous"], ["todo", "À traiter"], ["done", "Traitées"], ["mute", "En sourdine"]]),
      select("sort", "Trier par", Object.entries(SORTS).map(([k, v]) => [k === "recent" ? "" : k, v[0]])),
      h("div", { class: "checks" }, check("kev", "Exploitées"), check("rem", "À distance sans compte"))),
    results, selectionBar());
  draw();
}
