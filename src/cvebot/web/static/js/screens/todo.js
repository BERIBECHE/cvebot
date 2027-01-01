// À traiter : les priorités du moment, puis le reste par exploitation, mise à jour et produit
import { add, age, h, icon, name, plural, score, ask } from "../dom.js";
import { S } from "../store.js";
import { review } from "../detail.js";
import { clear, markDone, row, selectionBar, dueCell, epssCell } from "../rows.js";
import { BUCKETS, byDeadline, deadlines, dueOf } from "../deadline.js";
import * as visit from "../visit.js";
import { gestureHint } from "../swipe.js";
import { plan } from "../priority.js";
import { layout, item, register, opened, wide } from "../split.js";
import { radar } from "../radar.js";

const more = new Map();
const STEP = 15;
const FIRST = 8; // failles exploitées visibles d'emblée : la frise et les filtres montrent le reste
const UPDATES = 12;
let allKev = false;
let allUpdates = false;
let order = "risk";
let laterOpen = true;
let lastParams = "";
let dial = false;
try { dial = localStorage.getItem("accueil") === "cadran"; } catch { /* stockage bloqué */ }

const taskIds = (list) => [...byDeadline(list.filter((c) => c.kev)), ...list.filter((c) => !c.kev)].map((c) => c.id);
const worst = (list, fn) => { const v = list.map(fn).filter((x) => x != null); return v.length ? Math.max(...v) : null; };
const firstDue = (list) => list.map(dueOf).filter(Boolean).sort()[0] || null;
const slug = (key) => key.replace(/[^\w]+/g, "-");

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
  if (!best) return "Pas de version corrigée connue";
  if (best[1] === list.length) return best[0];
  if (best[1] < 2 || best[1] < list.length / 4) return "Correctifs différents selon la faille";
  return `${best[0]} : règle ${best[1]} failles sur ${list.length}`;
}

// Une mise à jour règle souvent plusieurs failles : c'est elle, l'unité de travail.
// Même produit et même version citée, mot pour mot : rien n'est deviné.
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

// Une ligne de logiciel, avec ses failles dépliables (cases à cocher comprises)
function software({ key, list, ids, title, product, subtitle, cells }) {
  const line = item({
    key, ids, product: product || title, group: true, mark: product || title, title, subtitle,
    label: `${title}, ${plural(list.length, "faille")}`,
    count: { n: list.length, label: `les ${list.length} failles de ${title}` }, cells,
  });
  if (!opened.has(key)) return line;
  const shown = more.get(key) || STEP;
  const byId = new Map(list.map((c) => [c.id, c]));
  return [line, ids.slice(0, shown).map((id) => row(byId.get(id), { key: `${key}/${id}`, ids, sub: true })),
    ids.length > shown && h("li", {}, h("button", { id: `more-${slug(key)}`, class: "more", onclick: () => { more.set(key, shown + 50); S.redraw(); } },
      `Afficher plus (${ids.length - shown} restantes)`))];
}

function task(t) {
  const reasons = [t.kev > 0 ? h("b", { class: "alarm" }, plural(t.kev, "exploitée")) : t.crit > 0 && h("span", {}, plural(t.crit, "critique")),
    t.remote && h("span", {}, "À distance sans compte")];
  return software({
    key: `t:${t.key}`, list: t.list, ids: taskIds(t.list), title: t.product,
    subtitle: reasons[0] || reasons[1] ? reasons : h("span", {}, t.list[0].impact || "Vulnérabilité"),
    cells: [epssCell(t.epss || null), dueCell(t.due)],
  });
}

const columns = (label, n, a, b, c, extra) => h("div", { class: "columns layout" },
  h("div", { class: "column-title" }, label, n != null && h("span", { class: "small-count" }, n), extra),
  h("span", { class: "amount" }, a), h("span", { class: "chance" }, b), h("span", { class: "due" }, c), h("span", { class: "go" }));

const block = (head, list) => h("section", { class: "block" }, head, h("ul", {}, list));

/* ---------- Filtre par produit (la carte des produits) ---------- */
async function productFilter(list, prod, set) {
  const map = new Map();
  for (const c of list) {
    for (const key of new Set(labels(c))) {
      if (!map.has(key)) map.set(key, { key, items: [], kev: 0, crit: 0 });
      const g = map.get(key);
      g.items.push(c);
      if (c.kev) g.kev++;
      if (c.level === 3) g.crit++;
    }
  }
  const body = h("div", { class: "atlas" });
  let chosen = null;
  const paint = () => {
    const sorted = [...map.values()].sort((a, b) =>
      (order === "risk" && (b.kev - a.kev || b.crit - a.crit)) || b.items.length - a.items.length || a.key.localeCompare(b.key));
    body.replaceChildren(
      h("label", { class: "check" }, "Trier ", h("select", { id: "map-order", onchange: (e) => { order = e.target.value; paint(); document.getElementById("map-order").focus(); } },
        h("option", { value: "risk", selected: order === "risk" }, "par risque"), h("option", { value: "total", selected: order === "total" }, "par nombre"))),
      h("p", { class: "muted small legend" }, "Une case par faille : ", h("i", { class: "cell kev" }), "exploitée ", h("i", { class: "cell l3" }), "critique ", h("i", { class: "cell" }), "autre"),
      h("div", { class: "products", id: "product-map" }, sorted.map(({ key, items, kev, crit }) =>
        h("button", { type: "button", id: `prod-${encodeURIComponent(key)}`, "aria-pressed": String(key === prod),
          onclick: () => { chosen = key === prod ? "" : key; body.closest("dialog").close(); },
          "aria-label": `${key} : ${plural(items.length, "faille")}, ${plural(kev, "exploitée")}, ${plural(crit, "critique")}` },
        h("span", { class: "product-line" }, h("span", {}, key), h("b", {}, items.length)),
        h("span", { class: "matrix", "aria-hidden": "true" }, [...items].sort((a, b) => b.kev - a.kev || b.level - a.level)
          .map((c) => h("i", { class: `cell${c.kev ? " kev" : c.level === 3 ? " l3" : ""}` })))))));
  };
  paint();
  await ask(`Filtrer par produit (${map.size})`, body, []);
  if (chosen != null) set("prod", chosen);
  document.getElementById("map-toggle")?.focus({ preventScroll: true });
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
  return h("div", { class: "news" },
    h("p", {}, list.length > 0 && h("strong", {}, plural(list.length, "nouvelle faille", "nouvelles failles")), text, list.length > 0 && (detail ? `, dont ${detail}.` : ".")),
    (list.length > 0 || active) && h("button", { id: "news-show", class: "text-button", "aria-pressed": String(active), onclick: () => set("new", active ? "" : "1") }, active ? "Tout afficher" : "Voir"),
    known && list.length > 0 && h("button", { id: "news-seen", class: "text-button", onclick: () => { visit.seenAll(); if (active) set("new", ""); else S.redraw(); document.getElementById("review")?.focus({ preventScroll: true }); } }, "J'ai vu"));
}

const labels = (c) => (c.products.length ? c.products : [name(c)]);
const scopes = [
  ["", "Toutes", () => true],
  ["kev", "Exploitées", (c) => c.kev],
  ["crit", "Critiques", (c) => c.level === 3],
];

export function render(root, params) {
  const redraw = () => S.redraw();
  const { todo } = S.view;
  const { now } = plan(todo);
  const urgent = new Set(now.flatMap((t) => t.list));
  const p = new URLSearchParams(params);
  const incoming = params && params !== lastParams;
  if (incoming) laterOpen = true;
  lastParams = params;
  const run = S.view.health.last_run;
  const late = !run || Date.now() - new Date(run) > 36e5;
  const jump = () => document.getElementById("later-toggle")?.scrollIntoView({ block: "start" });

  const setDial = (v) => {
    dial = v;
    try { localStorage.setItem("accueil", v ? "cadran" : "liste"); } catch { /* stockage bloqué */ }
    redraw();
  };
  const priorityIds = now.flatMap((t) => taskIds(t.list));
  const tools = h("div", { class: "tools" },
    h("div", { class: "titlebar" }, h("h1", { id: "now-title", tabindex: "-1" }, "À traiter"), h("span", { class: "total" }, todo.length),
      now.length > 0 && h("div", { class: "views", role: "group", "aria-label": "Présentation des priorités" },
        [["Liste", false], ["Cadran", true]].map(([label, v]) => h("button", { type: "button", id: `view-${label}`, "aria-pressed": String(dial === v), onclick: () => setDial(v) }, label))),
      priorityIds.length > 0 && h("button", { type: "button", id: "review-now", class: "control review-button", "aria-keyshortcuts": "r",
        "aria-label": `Passer en revue les priorités (${priorityIds.length} failles)`, onclick: () => review(priorityIds.map((i) => S.view.byId.get(i)), "review-now") },
        icon("play"), "Revue", h("kbd", {}, "R"))),
    late && h("p", { class: "late-run" }, h("a", { id: "late", href: "#/sante" }, run ? `Le bot n'a pas tourné depuis ${age(run).replace("il y a ", "")}` : "Le bot n'a pas encore tourné"), " : des failles récentes peuvent manquer."));

  const body = [];
  layout(root, tools, body);
  const scroller = document.getElementById("rows");
  if (!todo.length) {
    add(scroller, h("p", { class: "empty" }, "Rien en attente. Le bot te préviendra dès qu’une faille touche tes produits."));
    return;
  }

  if (!now.length) add(scroller, block(columns("Maintenant", 0, "", "", ""), h("li", { class: "empty" }, "Aucune tâche urgente.")));
  else if (dial) {
    for (const t of now) register(`t:${t.key}`, { ids: taskIds(t.list), product: t.product, group: true });
    add(scroller, radar(now));
  } else add(scroller, block(columns("Maintenant", now.length, "Failles", "EPSS max.", "CISA"), now.map(task)));

  // Les liens directs (palette, raccourcis) portent sur toute la liste. En ouvrant
  // « Ensuite » à la main, on conserve le tri du bot, sans les priorités du haut.
  const include = Boolean(params) && p.get("liste") !== "reste";
  const all = include ? todo : todo.filter((c) => !urgent.has(c));
  const prod = p.get("prod");
  const remoteOnly = p.has("rem");
  const fresh = p.has("new");
  const due = Object.hasOwn(BUCKETS, p.get("due")) ? p.get("due") : "";
  const byProduct = p.get("vue") === "produit";
  const [mode, , matches] = scopes.find(([v]) => v === p.get("focus")) || scopes[0];
  const set = (key, value, stay = false) => {
    if (value) p.set(key, value); else p.delete(key);
    if (key !== "liste" && !include) p.set("liste", "reste");
    if (include && !p.size) p.set("liste", "tout");
    if (p.size === 1 && p.get("liste") === "reste") p.delete("liste");
    clear();
    lastParams = p.toString();
    S.filters(lastParams);
    redraw();
    if (!stay) jump();
  };
  const pool = all.filter((c) => (!remoteOnly || c.remote) && (!fresh || visit.isRecent(c)));
  const local = pool.filter((c) => !prod || labels(c).includes(prod));
  const scoped = local.filter(matches);
  const exploited = scoped.filter((c) => c.kev);
  const kev = byDeadline(due ? exploited.filter(BUCKETS[due][1]) : exploited);
  const rest = due ? [] : scoped.filter((c) => !c.kev);
  const items = [...kev, ...rest];

  add(scroller, h("div", { class: "later-head" },
    h("h2", {}, h("button", { id: "later-toggle", "aria-expanded": String(laterOpen), "aria-controls": "later-content",
      onclick: () => { laterOpen = !laterOpen; clear(); redraw(); if (laterOpen) jump(); } },
    icon(laterOpen ? "down" : "right"), "Ensuite", h("span", { class: "small-count" }, plural(todo.length - urgent.size, "faille")))),
    laterOpen && items.length > 0 && h("button", { type: "button", id: "review", class: "text-button", onclick: () => review(kev.length ? kev : items),
      "aria-label": kev.length ? `Passer en revue les failles exploitées (${kev.length})` : `Passer en revue les failles filtrées (${items.length})` },
      kev.length ? `Revue des exploitées (${kev.length})` : `Revue des failles (${items.length})`)));
  const later = h("div", { id: "later-content", hidden: !laterOpen });
  add(scroller, later);
  if (!laterOpen) return;
  if (incoming) queueMicrotask(jump);

  const filter = (key, label, on, value, n) => h("button", { type: "button", class: "filter", id: `f-${key}`, "aria-pressed": String(on), onclick: () => set(key === "rem" ? "rem" : "focus", value) },
    h("span", { class: "box", "aria-hidden": "true" }, icon("check")), label, h("span", { class: "small-count" }, n));
  add(later,
    h("div", { class: "filters", role: "group", "aria-label": "Filtres" },
      filter("kev", "Exploitées", mode === "kev", mode === "kev" ? "" : "kev", local.filter((c) => c.kev).length),
      filter("crit", "Critiques", mode === "crit", mode === "crit" ? "" : "crit", local.filter((c) => c.level === 3).length),
      filter("rem", "À distance", remoteOnly, remoteOnly ? "" : "1", all.filter((c) => c.remote).length),
      h("button", { type: "button", id: "map-toggle", class: "text-button", "aria-haspopup": "dialog", onclick: () => productFilter(pool.filter(matches), prod, set) }, "Produit…"),
      prod && h("button", { type: "button", id: "remove-prod", class: "chip", onclick: () => set("prod", ""), "aria-label": `Retirer le filtre ${prod}` }, prod, icon("close")),
      urgent.size > 0 && h("label", { class: "check include" },
        h("input", { id: "include-now", type: "checkbox", checked: include, onchange: (e) => set("liste", e.target.checked ? "tout" : "reste", true) }),
        `Avec les priorités (${urgent.size})`)),
    all.length ? news(all, fresh, set) : h("p", { class: "empty" }, "Toutes les failles sont déjà dans « Maintenant »."),
    h("span", { class: "sr-only", role: "status" }, plural(items.length, "faille affichée", "failles affichées")));
  if (!all.length) return;

  const filtered = Boolean(prod || mode || fresh);
  const fixable = rest.filter((c) => c.fix);
  const nofix = rest.filter((c) => !c.fix);
  const ups = byProduct ? [] : updates(fixable);
  const kevShown = allKev || filtered || due || kev.length <= FIRST + 2 ? kev.length : FIRST;
  const upsShown = allUpdates || ups.length <= UPDATES + 3 ? ups.length : UPDATES;
  const reveal = (id, label, first, open) => h("li", {}, h("button", { id, class: "more", onclick: () => { open(); redraw(); document.getElementById(first)?.focus({ preventScroll: true }); } }, label));
  const views = h("div", { class: "views", role: "group", "aria-label": "Regrouper" },
    [["", "Par mise à jour"], ["produit", filtered ? "En liste" : "Par produit"]].map(([v, label]) =>
      h("button", { type: "button", id: `vue-${v}`, "aria-pressed": String(byProduct === Boolean(v)), onclick: () => set("vue", v, true) }, label)));
  const productRow = ({ key, list }) => software({
    key: `g:${key}`, list, ids: list.map((c) => c.id), title: key,
    subtitle: h("span", {}, mainFix(list)),
    cells: [h("span", { class: "chance" }, score(worst(list, (c) => c.cvss))), dueCell(firstDue(list))],
  });
  const updateRow = ({ key, product, fix, list }) => {
    const recent = list.filter(visit.isNew).length;
    return software({
      key: `u:${key}`, list, ids: list.map((c) => c.id), title: product,
      subtitle: [recent > 0 && h("b", {}, plural(recent, "nouvelle")), h("span", {}, fix.replace(/^Mettre à jour /, "").replace(/^vers /, "Vers "))],
      cells: [h("span", { class: "chance" }, score(worst(list, (c) => c.cvss))), dueCell(firstDue(list))],
    });
  };
  const flat = (list) => (filtered ? list.map((c) => row(c)) : groups(list).map(productRow));
  const flatHead = (label, n, extra) => (filtered ? columns(label, n, "CVSS", "EPSS", "CISA", extra) : columns(label, n, "Failles", "CVSS max.", "CISA", extra));

  add(later,
    exploited.length > 0 && h("section", { class: "block" },
      columns("Exploitées", kev.length, "CVSS", "EPSS", "CISA"),
      deadlines(exploited, due, (k, v) => set(k, v, true)),
      gestureHint(),
      h("ul", {}, kev.slice(0, kevShown).map((c) => row(c)),
        kev.length > kevShown && reveal("kev-more", `Afficher les ${kev.length - kevShown} autres exploitées`, `row-${kev[kevShown].id}`, () => { allKev = true; }))),
    rest.length > 0 && !byProduct && block(columns("Mises à jour à faire", ups.length, "Failles", "CVSS max.", "CISA", views),
      [ups.length ? ups.slice(0, upsShown).map(updateRow) : h("li", { class: "empty" }, "Aucune version corrigée connue pour ces failles."),
        ups.length > upsShown && reveal("ups-more", `Afficher les ${ups.length - upsShown} autres mises à jour`, `row-u:${ups[upsShown].key}`, () => { allUpdates = true; })]),
    nofix.length > 0 && !byProduct && block(flatHead("Sans version corrigée connue", nofix.length), flat(nofix)),
    rest.length > 0 && byProduct && block(flatHead(filtered ? "Autres failles" : "Par produit", rest.length, views), flat(rest)),
    !items.length && h("p", { class: "empty" }, "Aucune faille avec ces filtres. ",
      h("button", { id: "reset-todo", class: "control", onclick: () => {
        clear(); S.filters(include ? "liste=tout" : ""); redraw(); jump();
        document.getElementById("f-kev")?.focus({ preventScroll: true });
      } }, "Tout afficher")));
  if (S.view.canAct) scroller.parentElement.append(selectionBar());
}
