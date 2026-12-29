// Explorer : toutes les CVE connues du bot. Les filtres vivent dans l'adresse.
import { add, h, icon, name, plain, plural, LEVELS } from "../dom.js";
import { S } from "../store.js";
import { clear, row, selectionBar, selection, toggle } from "../rows.js";

const PAGE = 100;
let shown = PAGE;
let last = "";
let expanded = false;

const SORTS = {
  recent: ["Plus récentes", (a, b) => (b.ts || "").localeCompare(a.ts || "")],
  cvss: ["CVSS le plus haut", (a, b) => (b.cvss ?? -1) - (a.cvss ?? -1)],
  epss: ["Risque d'exploitation (EPSS)", (a, b) => (b.epss ?? -1) - (a.epss ?? -1)],
  level: ["Gravité", (a, b) => b.level - a.level || (b.cvss ?? -1) - (a.cvss ?? -1)],
};
const text = (c) => (c._s ??= plain([c.id, c.label, c.products.join(" "), c.impact, c.desc].join(" ")));

function filter(p) {
  const words = plain(p.get("q") || "").split(/\s+/).filter(Boolean);
  const per = Number(p.get("per"));
  const since = [1,7,30,90].includes(per) ? new Date(Date.now() - per * 864e5).toISOString() : "";
  const start = Number(p.get("from")), end = Number(p.get("until"));
  const todo = new Set(S.view.todo);
  const st = p.get("st");
  return S.view.cves.filter((c) =>
    (!p.get("lvl") || c.level === +p.get("lvl")) && (!p.get("prod") || c.products.includes(p.get("prod")))
    && (!p.get("kev") || c.kev) && (!p.get("rem") || c.remote) && (!since || (c.ts || "") > since)
    && (!st || (st === "done" ? c.handled_at : st === "mute" ? S.view.isMuted(c) : todo.has(c)))
    && (!start || (+new Date(c.ts) >= start && +new Date(c.ts) < end))
    && (!p.has("noms") || !c.products.some(k => k.startsWith("Microsoft")))
    && words.every((w) => text(c).includes(w)))
    .sort((Object.hasOwn(SORTS,p.get("sort")) ? SORTS[p.get("sort")] : SORTS.recent)[1]);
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
  const results = h("div", {class:"results"});
  const active = h("div", {class:"filter-info"});
  const reset = () => { clear(); S.filters(""); S.redraw(); document.getElementById("search").focus(); };
  const draw = () => {
    if (p.toString() !== last) { shown = PAGE; last = p.toString(); }
    const list = filter(p);
    const id = (p.get("q") || "").trim().toUpperCase();
    const visible = list.slice(0,shown);
    const ids = visible.map(c => c.id);
    const selected = ids.filter(k => selection.has(k)).length;
    const check = h("input", { id:"all-visible", type:"checkbox", checked:selected===ids.length, onchange:e=>toggle(ids,e.target.checked) });
    check.indeterminate = selected > 0 && selected < ids.length;
    const date = k => new Date(+p.get(k)-(k==="until"?1:0)).toLocaleDateString("fr-FR");
    const count = [...p.keys()].filter(k=>!["q","until"].includes(k)).length;
    active.replaceChildren();
    add(active,
      h("button", { type:"button", id:"filters-toggle", "aria-expanded":String(expanded), onclick:() => {
        expanded=!expanded; document.getElementById("filters-toggle").setAttribute("aria-expanded",String(expanded));
      } }, icon("chevron"), `Filtres${count ? ` (${count})` : ""}`),
      p.has("from") && h("button", { type:"button", id:"remove-range", onclick:()=>{ p.delete("until"); set("from",""); } }, date("from")===date("until") ? date("from") : `${date("from")} – ${date("until")}`, icon("close")),
      p.has("noms") && h("button", { type:"button", id:"remove-ms", onclick:()=>set("noms","") }, "Sans Microsoft",icon("close")),
      p.size > 0 && h("button", { type:"button", class:"ghost", id:"reset", onclick:reset }, "Réinitialiser"));
    results.replaceChildren();
    add(results,
      h("div", { class: "count" }, h("p", { role: "status" }, plural(list.length, "faille")),
        list.length > 0 && h("button", { id:"export", class: "ghost", onclick: () => exportCsv(list) }, "Exporter en CSV")),
      list.length > 0 && S.view.canAct && h("label", {class:"check visible"}, check, `Sélectionner les lignes affichées (${ids.length})`),
      /^CVE-\d{4}-\d{4,}$/.test(id) && !S.view.byId.has(id)
        ? h("p", { class: "empty" }, `${id} n'a pas été retenue par le bot. `, h("a", { href: `#/cve/${id}` }, "Chercher sa fiche sur cve.org"))
        : !list.length && h("p", { class: "empty" }, "Aucune faille ne correspond. Retire un filtre ou change la recherche."),
      h("ul", { class: "rows" }, visible.map((c) => row(c, { fix: false }))),
      list.length > shown && h("button", { id: "ex-more", class: "more", onclick: () => {
        const next = list[shown]; shown += PAGE; draw();
        document.getElementById(`row-${next.id}`)?.focus({ preventScroll:true });
      } }, `Afficher plus (${(list.length - shown).toLocaleString("fr-FR")} restantes)`));
  };
  const set = (k, v) => {
    if (v) p.set(k, v); else p.delete(k);
    clear();
    S.filters(p.toString());
    draw();
  };
  const select = (k, label, options) => h("label", { class: "field" }, label,
    h("select", { id: `f-${k}`, onchange: (e) => set(k, e.target.value) }, options.map(([v, t]) => h("option", { value: v, selected: (p.get(k) || "") === v }, t))));
  const check = (k, label) => h("label", { class: "check" }, h("input", { type: "checkbox", id: `f-${k}`, checked: Boolean(p.get(k)), onchange: (e) => set(k, e.target.checked ? "1" : "") }), label);
  let timer;
  const products = [...new Set([...S.view.cves.flatMap((c) => c.products),...S.view.watchlist.products.map(p => p.name)])].sort((a, b) => a.localeCompare(b));
  add(root,
    h("header", { class: "phead" }, h("h1", {}, "Explorer"),h("p",{class:"lead"},`${plural(S.view.cves.length,"faille enregistrée","failles enregistrées")} par le bot`)),
    h("form", { class: "filters", role: "search", onsubmit: (e) => e.preventDefault() },
      h("label", { class: "field wide" }, "Rechercher",
        h("input", { type: "search", id: "search", value: p.get("q") || "", placeholder: "Produit, CVE, type de faille…", autocomplete: "off",
          oninput: (e) => {
            clearTimeout(timer);
            if (e.target.value) p.set("q",e.target.value); else p.delete("q");
            S.filters(p.toString());
            timer = setTimeout(() => { if (e.target.isConnected && !document.querySelector(".sheet")) { clear(); draw(); } }, 120);
          } })),
      active,
      select("lvl", "Gravité", [["", "Toutes"], ["3", "Critique"], ["2", "Haute"], ["1", "Moyenne"]]),
      select("prod", "Produit", [["", "Tous"], ...products.map((x) => [x, x])]),
      select("per", "Période", [["", "Tout"], ["1", "24 heures"], ["7", "7 jours"], ["30", "30 jours"], ["90", "90 jours"]]),
      select("st", "Suivi", [["", "Tous"], ["todo", "À traiter"], ["done", "Traitées"], ["mute", "En sourdine"]]),
      select("sort", "Trier par", Object.entries(SORTS).map(([k, v]) => [k === "recent" ? "" : k, v[0]])),
      h("div", { class: "checks" }, check("kev", "Exploitées"), check("rem", "À distance sans compte"))),
    results, selectionBar());
  draw();
}
