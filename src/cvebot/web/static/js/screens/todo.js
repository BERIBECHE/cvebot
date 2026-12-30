// À traiter : les failles exploitées d'abord, puis une « tournée » par produit
import { add, age, h, icon, name, plural, score, toast, LEVELS } from "../dom.js";
import { S } from "../store.js";
import { review } from "../detail.js";
import { clear, markDone, mute, row, selectionBar, sev } from "../rows.js";
import { BUCKETS, byDeadline, deadlines } from "../deadline.js";
import * as visit from "../visit.js";
import { gestureHint } from "../swipe.js";
import { plan } from "../priority.js";
import { priorities } from "../now.js";

const opened = new Set();
const more = new Map();
const STEP = 15;
const FIRST = 8; // failles exploitées visibles d'emblée : la frise et les filtres montrent le reste
const UPDATES = 12;
let allKev = false;
let allUpdates = false;
let expanded = false;
let order = "risk";
let laterOpen = false;
let lastParams = "";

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

function group({ key, list }, redraw, fixes = true) {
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
    fixes && h("p", { class: "gfix" }, mainFix(list)),
    open && h("div", { id: `${id}-l` }, h("ul", { class: "rows" }, list.slice(0, shown).map((c) => row(c))),
      list.length > shown && h("button", { id: `${id}-more`, class: "more", onclick: () => { more.set(key, shown + 50); redraw(); } },
        `Afficher plus (${list.length - shown} restantes)`)));
}

// Une mise à jour règle souvent plusieurs failles : c'est elle, l'unité de travail.
// Même produit et même version citée, mot pour mot : rien n'est deviné.
const VERSION = /^Mettre à jour vers (.+?)( ou plus récent.*)$/;
function updates(items) {
  const map = new Map();
  for (const c of items) {
    const key = `${name(c)} ${c.fix}`;
    if (!map.has(key)) map.set(key, { key, product: name(c), fix: c.fix, list: [] });
    map.get(key).list.push(c);
  }
  const count = (u, fn) => u.list.filter(fn).length;
  return [...map.values()].map((u) => ({ ...u, crit: count(u, (c) => c.level === 3), remote: count(u, (c) => c.remote) }))
    .sort((a, b) => (b.crit > 0) - (a.crit > 0) || b.list.length - a.list.length || b.remote - a.remote || a.product.localeCompare(b.product));
}

async function copy({ product, fix, list, remote }) {
  const max = Math.max(...list.map((c) => c.cvss || 0));
  const text = [`${product} : ${fix[0].toLowerCase()}${fix.slice(1)}`,
    `${plural(list.length, "faille")}${remote ? `, dont ${remote} à distance sans compte` : ""}${max ? `, CVSS max ${score(max)}` : ""}`,
    ...list.map((c) => `- ${c.id} (${LEVELS[c.level]}, CVSS ${score(c.cvss)})${c.impact ? ` : ${c.impact}` : ""}`)].join("\n");
  try { await navigator.clipboard.writeText(text); toast(`${product} : mise à jour et liste des failles copiées.`); }
  catch { toast("Copie refusée par le navigateur."); }
}

function update(u, redraw) {
  const { key, product, fix, list, remote } = u;
  const open = opened.has(key);
  const shown = more.get(key) || STEP;
  const recent = list.filter(visit.isNew).length;
  const ids = list.map((c) => c.id);
  const id = `u-${key.replace(/[^\w]+/g, "-")}`;
  const [, version, rest] = fix.match(VERSION) || [null, fix, ""];
  return h("li", { class: "update" },
    h("div", { class: "uhead" },
      h("h3", {}, h("button", { id, class: "utoggle", "aria-expanded": String(open), "aria-controls": `${id}-l`, onclick: () => {
        if (open) opened.delete(key); else opened.add(key);
        redraw();
      } }, icon("chevron"), h("span", { class: "uname" }, product), " ",
      h("span", { class: "uversion" }, h("b", {}, version), rest))),
      h("p", { class: "ucount" }, h("strong", {}, plural(list.length, "faille"), recent > 0 && h("span", { class: "new" }, plural(recent, "nouvelle"))),
        h("span", { class: "matrix", "aria-hidden": "true" }, list.map((c) => h("i", { class: `l${c.level}` }))),
        h("span", { class: "sr-only" }, `${plural(u.crit, "critique")}, ${plural(list.length - u.crit, "haute")}`),
        remote > 0 && h("small", {}, icon("remote"), `${remote} à distance sans compte`)),
      h("div", { class: "rowacts" },
        S.view.canAct && h("button", { id: `${id}-done`, class: "done", "aria-label": `Marquer ${product} ${version} comme traité`,
          onclick: () => markDone(ids, `Les ${ids.length} failles réglées par cette mise à jour sortiront de la liste à traiter.`) }, icon("check"), "Traité"),
        h("button", { id: `${id}-copy`, class: "ghost copy", title: "Copier pour un ticket", "aria-label": `Copier ${product} ${version} pour un ticket`, onclick: () => copy(u) }, icon("copy")))),
    open && h("div", { id: `${id}-l` }, h("ul", { class: "rows" }, list.slice(0, shown).map((c) => row(c, { fix: false }))),
      list.length > shown && h("button", { id: `${id}-more`, class: "more", onclick: () => { more.set(key, shown + 50); redraw(); } },
        `Afficher plus (${list.length - shown} restantes)`)));
}

function news(all, active, set) {
  const list = all.filter(visit.isRecent);
  const known = visit.since();
  const kev = list.filter((c) => c.kev).length;
  const crit = list.filter((c) => c.level === 3).length;
  const detail = [kev && plural(kev, "exploitée"), crit && plural(crit, "critique")].filter(Boolean).join(" et ");
  const text = known
    ? (list.length ? ` depuis ta visite ${visit.when()}` : `Rien de nouveau depuis ta visite ${visit.when()}.`)
    : (list.length ? " ces 7 derniers jours" : "Aucune nouvelle faille ces 7 derniers jours.");
  return h("div", { class: `news${list.length ? "" : " quiet"}` },
    h("p", {}, list.length > 0 && h("strong", {}, plural(list.length, "nouvelle faille", "nouvelles failles")), text, list.length > 0 && (detail ? `, dont ${detail}.` : ".")),
    (list.length > 0 || active) && h("button", { id: "news-show", "aria-pressed": String(active), onclick: () => set("new", active ? "" : "1") }, active ? "Tout afficher" : "Voir"),
    known && list.length > 0 && h("button", { id: "news-seen", class: "ghost", onclick: () => { visit.seenAll(); if (active) set("new", ""); else S.redraw(); document.getElementById("review")?.focus({ preventScroll: true }); } }, icon("check"), "J'ai vu"));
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
  const { todo } = S.view;
  const { now } = plan(todo);
  const urgent = new Set(now.flatMap(t => t.list));
  const p = new URLSearchParams(params);
  const incoming = params && params !== lastParams;
  if (incoming) laterOpen = true;
  lastParams = params;
  const run = S.view.health.last_run;
  const late = !run || Date.now() - new Date(run) > 36e5;
  const jump = () => document.getElementById("later-toggle")?.scrollIntoView({ block: "start" });
  add(root,
    h("header", { class:"deskhead" }, h("div", {}, h("h1", {}, "À traiter"),
      h("p", { class:"lead" }, todo.length ? `${plural(todo.length,"faille")} en 30 jours.` : "Rien en attente. Le bot te préviendra dès qu’une faille touche tes produits.",
        late && [" ", h("a", { id: "late", href: "#/sante" }, run ? `Le bot n'a pas tourné depuis ${age(run).replace("il y a ", "")}` : "Le bot n'a pas encore tourné"), " : des failles récentes peuvent manquer."]))),
    priorities(now, urgent.size));
  if (!todo.length) return;
  const body = h("div", { id: "later-content", hidden: !laterOpen });
  add(root, h("section", { class: "later" },
    h("h2", {}, h("button", { id: "later-toggle", "aria-expanded": String(laterOpen), "aria-controls": body.id,
      onclick: () => {
        laterOpen = !laterOpen;
        clear();
        redraw();
        if (laterOpen) jump();
      } }, icon("chevron"), "Plus tard", h("span", {}, plural(todo.length - urgent.size, "faille")))),
    body));
  if (!laterOpen) return;
  if (incoming) queueMicrotask(jump);

  // Les liens directs (palette, raccourcis) portent sur toute la liste. En ouvrant
  // « Plus tard » à la main, on conserve le tri du bot, sans les priorités du haut.
  const include = Boolean(params) && p.get("liste") !== "reste";
  const all = include ? todo : todo.filter(c => !urgent.has(c));
  const prod = p.get("prod");
  const remoteOnly = p.has("rem");
  const fresh = p.has("new");
  const due = Object.hasOwn(BUCKETS, p.get("due")) ? p.get("due") : "";
  const byProduct = p.get("vue") === "produit";
  const [mode,,matches] = scopes.find(([v]) => v === p.get("focus")) || scopes[0];
  const set = (key, value, stay = false) => {
    if (value) p.set(key,value); else p.delete(key);
    if (key !== "liste" && !include) p.set("liste", "reste");
    if (include && !p.size) p.set("liste", "tout");
    if (p.size === 1 && p.get("liste") === "reste") p.delete("liste");
    clear();
    lastParams = p.toString();
    S.filters(lastParams);
    redraw();
    if (!stay) jump();
  };
  const pool = all.filter(c => (!remoteOnly || c.remote) && (!fresh || visit.isRecent(c)));
  const local = pool.filter(c => !prod || labels(c).includes(prod));
  const scoped = local.filter(matches);
  const exploited = scoped.filter((c) => c.kev);
  const kev = byDeadline(due ? exploited.filter(BUCKETS[due][1]) : exploited);
  const rest = due ? [] : scoped.filter(c => !c.kev);
  const items = [...kev, ...rest];
  const fixable = rest.filter((c) => c.fix);
  const nofix = rest.filter((c) => !c.fix);
  const ups = byProduct ? [] : updates(fixable);
  const filtered = Boolean(prod || mode || fresh);
  const kevShown = allKev || filtered || due || kev.length <= FIRST + 2 ? kev.length : FIRST;
  const upsShown = allUpdates || ups.length <= UPDATES + 3 ? ups.length : UPDATES;
  const heading = (label, n, extra) => h("div", {class:"queuehead"}, h("h2", {}, icon(label === "Exploitées" ? "mark" : "patch"), label, h("b", {}, n)), extra);
  const reveal = (id, label, first, open) => h("button", { id, class: "more", onclick: () => { open(); redraw(); document.getElementById(first)?.focus({ preventScroll: true }); } }, label);
  const views = rest.length > 0 && h("div", { class: "scopes views", role: "group", "aria-label": "Regrouper" },
    [["", "Par mise à jour"], ["produit", filtered ? "En liste" : "Par produit"]].map(([v, label]) =>
      h("button", { id: `vue-${v}`, "aria-pressed": String(byProduct === Boolean(v)), onclick: () => set("vue", v, true) }, label)));
  const flat = (list, fixes) => filtered ? h("ul", {class:"rows"}, list.map(c => row(c, { fix: fixes }))) : groups(list).map(g => group(g, redraw, fixes));
  add(body,
    h("div", { class:"deskhead" },
      urgent.size > 0 && h("label", { class: "check" },
        h("input", { id: "include-now", type: "checkbox", checked: include,
          onchange: e => set("liste", e.target.checked ? "tout" : "reste") }),
        `Inclure aussi les failles de « À faire maintenant » (${urgent.size})`),
      items.length > 0 && h("button", { id:"review", class:"primary", onclick:() => review(kev.length ? kev : items),
        "aria-label":kev.length ? `Passer en revue les failles exploitées (${kev.length})` : `Passer en revue les failles filtrées (${items.length})` },
        icon("play"), h("span", {}, "Revue", h("span", { class:"long" }, kev.length ? " des exploitées" : " des failles"), ` (${kev.length || items.length})`))),
    all.length ? news(all, fresh, set) : h("p", { class: "hint" }, "Toutes les failles sont déjà dans « À faire maintenant »."),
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
        exploited.length > 0 && h("section", { class:"urgent" }, heading("Exploitées",kev.length),
          h("p", { class:"hint" }, "Applique le correctif de l'éditeur, ou cesse d'utiliser le produit s'il n'y en a pas. L'échéance est celle de la CISA."),
          deadlines(exploited, due, (k, v) => set(k, v, true)),
          gestureHint(),
          h("ul", {class:"rows"}, kev.slice(0, kevShown).map(c => row(c,{kev:false}))),
          kev.length > kevShown && reveal("kev-more", `Afficher les ${kev.length - kevShown} autres exploitées`, `row-${kev[kevShown].id}`, () => { allKev = true; })),
        rest.length > 0 && !byProduct && h("section", {}, heading("Mises à jour à faire", ups.length, views),
          ups.length > 0 ? h("p", { class:"hint" }, `${plural(ups.length, "mise à jour règle", "mises à jour règlent")} ${plural(fixable.length, "faille")}. Compare avec ta version avant de marquer traité.`)
            : h("p", { class:"hint" }, "Aucune version corrigée connue pour ces failles."),
          ups.length > 0 && h("ul", { class:"updates" }, ups.slice(0, upsShown).map((u) => update(u, redraw))),
          ups.length > upsShown && reveal("ups-more", `Afficher les ${ups.length - upsShown} autres mises à jour`, `u-${ups[upsShown].key.replace(/[^\w]+/g, "-")}`, () => { allUpdates = true; })),
        nofix.length > 0 && !byProduct && h("section", { class:"nofix" }, heading("Sans version corrigée connue", nofix.length),
          h("p", { class:"hint" }, "Ouvre la fiche pour lire l'avis de l'éditeur."), flat(nofix, false)),
        rest.length > 0 && byProduct && h("section", {}, heading(filtered ? "Autres failles" : "Par produit", rest.length, views), flat(rest, true)),
        !items.length && h("p", {class:"empty"}, "Aucune faille avec ces filtres. ",
          h("button", {id:"reset-todo",onclick:()=>{
            clear(); S.filters(include ? "liste=tout" : ""); redraw(); jump();
            document.getElementById("scope-")?.focus({ preventScroll: true });
          }}, "Tout afficher")))),
    S.view.canAct && selectionBar());
}
