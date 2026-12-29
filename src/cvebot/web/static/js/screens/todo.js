// À traiter : les failles exploitées d'abord, puis une « tournée » par produit
import { add, h, icon, name, plural, score } from "../dom.js";
import { S } from "../store.js";
import { review } from "../detail.js";
import { clear, markDone, mute, row, selectionBar, sev } from "../rows.js";

const opened = new Set();
const more = new Map();
const STEP = 15;
let expanded = false;
let order = "risk";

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
      h("span", { class: "gmax" }, "max ", h("b", {}, score(Math.max(...list.map((c) => c.cvss || 0)) || null))),
      S.view.canAct && h("div", { class: "rowacts" },
        h("button", { id:`${id}-done`, onclick: () => markDone(ids, `Les ${ids.length} failles de ce groupe sortiront de la liste à traiter.`), "aria-label": `Marquer tout ${key} comme traité` }, "Tout traité"),
        h("button", { id:`${id}-mute`, class: "ghost", onclick: () => mute(ids, `${plural(ids.length, "faille")} de ${key}`), "aria-label": `Mettre les failles de ${key} en sourdine` }, "Sourdine"))),
    h("p", { class: "gfix" }, mainFix(list)),
    open && h("div", { id: `${id}-l` }, h("ul", { class: "rows" }, list.slice(0, shown).map((c) => row(c))),
      list.length > shown && h("button", { id: `${id}-more`, class: "more", onclick: () => { more.set(key, shown + 50); redraw(); } },
        `Afficher plus (${list.length - shown} restantes)`)));
}

const labels = (c) => c.products.length ? c.products : [name(c)];
const scopes = [
  ["", "Toutes", () => true],
  ["kev", "Exploitées", (c) => c.kev],
  ["crit", "Critiques", (c) => c.level === 3],
];

function atlas(list, prod, set) {
  const map = new Map();
  for (const c of list) {
    for (const key of new Set(labels(c))) {
      if (!map.has(key)) map.set(key, { key, items:[], kev:0, crit:0 });
      const g = map.get(key);
      g.items.push(c);
      if (c.kev) g.kev++;
      if (c.level === 3) g.crit++;
    }
  }
  const sorted = [...map.values()].sort((a,b) =>
    (order === "risk" && (b.kev-a.kev || b.crit-a.crit)) || b.items.length-a.items.length || a.key.localeCompare(b.key));
  const select = (key) => {
    expanded = false;
    set("prod", key === prod ? "" : key);
    if (matchMedia("(max-width:980px)").matches) document.getElementById("map-toggle").focus({preventScroll:true});
  };
  return h("aside", { class:"atlas", "aria-label":"Filtrer par produit" },
    h("button", { id:"map-toggle", class:"atlas-toggle", "aria-expanded":String(expanded), "aria-controls":"atlas-content",
      onclick:() => { expanded = !expanded; S.redraw(); } }, icon("map"), expanded ? "Fermer le filtre" : `Filtrer par produit (${map.size})`, icon("chevron")),
    h("div", { id:"atlas-content" },
      h("a", {class:"skip",href:"#scope-",onclick:e=>{e.preventDefault();document.getElementById("scope-").focus();}}, "Aller aux failles"),
      h("div", { class:"atlashead" }, h("h2", {}, "Produits", ` (${map.size})`),
        h("select", { id:"map-order", "aria-label":"Trier les produits", onchange:e => {
          order = e.target.value; S.redraw(); document.getElementById("product-map").scrollTop = 0;
        } }, h("option", { value:"risk", selected:order === "risk" }, "Par risque"), h("option", { value:"total", selected:order === "total" }, "Par nombre"))),
      h("p", { class:"hint" }, "Un symbole par faille. Les symboles creux indiquent les failles exploitées."),
      h("div", { class:"matrix-key" }, sev(3), sev(2)),
      h("div", { class:"products", id:"product-map" }, sorted.map(({key,items,kev,crit}) =>
        h("button", { id:`prod-${encodeURIComponent(key)}`, "aria-pressed":String(key===prod), onclick:() => select(key),
          "aria-label":`${key} : ${plural(items.length,"faille")}, ${plural(kev,"exploitée")}, ${plural(crit,"critique")}, ${plural(items.length-crit,"haute")}`,
          title:`${key} : ${plural(kev,"exploitée")}, ${plural(crit,"critique")}, ${plural(items.length-crit,"haute")}` },
        h("span", { class:"product-line" }, key, h("strong", {}, items.length), key===prod && icon("check")),
        h("span", { class:"matrix", "aria-hidden":"true" }, items.map(c => h("i", { class:`l${c.level}${c.kev ? " hit" : ""}` }))))))));
}

export function render(root, params) {
  const redraw = () => S.redraw();
  const all = S.view.todo;
  const p = new URLSearchParams(params);
  const prod = p.get("prod");
  const remoteOnly = p.has("rem");
  const [mode,,matches] = scopes.find(([v]) => v === p.get("focus")) || scopes[0];
  const set = (key, value) => {
    if (value) p.set(key,value); else p.delete(key);
    clear();
    S.filters(p.toString());
    redraw();
    scrollTo(0,0);
  };
  const pool = all.filter(c => !remoteOnly || c.remote);
  const local = pool.filter(c => !prod || labels(c).includes(prod));
  const items = local.filter(matches);
  const kev = items.filter((c) => c.kev);
  const rest = items.filter(c => !c.kev);
  const heading = (label, n) => h("div", {class:"queuehead"}, h("h2", {}, icon(label === "Exploitées" ? "mark" : "patch"), label, h("b", {}, n)));
  add(root,
    h("header", { class:"deskhead" }, h("div", {}, h("h1", {}, "À traiter"),
      h("p", { class:"lead" }, all.length ? `${plural(all.length,"faille")} en 30 jours` : "Rien en attente. Le bot te préviendra dès qu’une faille touche tes produits.")),
      items.length > 0 && h("button", { id:"review", class:"primary", onclick:() => review(kev.length ? kev : items),
        "aria-label":kev.length ? `Passer en revue les failles exploitées (${kev.length})` : `Passer en revue les failles filtrées (${items.length})` },
        icon("play"), h("span", {}, "Revue", h("span", { class:"long" }, kev.length ? " des exploitées" : " des failles"), ` (${kev.length || items.length})`))),
    all.length > 0 && h("div", { class:"desk" },
      atlas(pool.filter(matches), prod, set),
      h("div", { class:"queue" },
        h("div", { class:"scope" },
          h("div", { class:"scopes", role:"group", "aria-label":"Priorité" }, scopes.map(([key,label,fn]) =>
            h("button", { id:`scope-${key}`, "aria-pressed":String(mode === key), onclick:() => set("focus",key) }, label, h("b", {}, local.filter(fn).length)))),
          h("label", { class:"check" }, h("input", { type:"checkbox", id:"remote-only", checked:remoteOnly, onchange:e => set("rem", e.target.checked ? "1" : "") }),
            "À distance sans compte")),
        prod && h("button", { id:"remove-prod", class:"unfilter", onclick:() => set("prod",""), "aria-label":`Retirer le filtre ${prod}` }, prod, icon("close")),
        h("span", { class:"sr-only", role:"status" }, plural(items.length,"faille affichée","failles affichées")),
        kev.length > 0 && h("section", { class:"urgent" }, heading("Exploitées",kev.length), h("ul", {class:"rows"}, kev.map(c => row(c,{kev:false})))),
        rest.length > 0 && h("section", {}, heading(prod || mode ? "Autres failles" : "Par produit", rest.length),
          prod || mode ? h("ul", {class:"rows"}, rest.map(c => row(c))) : groups(rest).map(g => group(g, redraw))),
        !items.length && h("p", {class:"empty"}, "Aucune faille avec ces filtres. ", h("a", {href:"#/a-traiter"}, "Tout afficher")))),
    selectionBar());
}
