// Explorer : toutes les CVE connues du bot. Les filtres vivent dans l'adresse.
import { add, h, icon, name, plain, plural, LEVELS } from "../dom.js";
import { S } from "../store.js";
import { clear, row, selectionBar, selection, toggle } from "../rows.js";
import { layout, entries, mirror } from "../split.js";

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

const LVL_OPTIONS = [["", "Toutes"], ["3", "Critique"], ["2", "Haute"], ["1", "Moyenne"]];
const PER_OPTIONS = [["", "Tout"], ["1", "24 h"], ["7", "7 j"], ["30", "30 j"], ["90", "90 j"]];
const PER_LABELS = { 1: "24 heures", 7: "7 jours", 30: "30 jours", 90: "90 jours" };
const ST_OPTIONS = [["", "Tous"], ["todo", "À traiter"], ["done", "Traitées"], ["mute", "En sourdine"]];
const ST_LABELS = { todo: "À traiter", done: "Traitées", mute: "En sourdine" };

const text = (c) => (c._s ??= plain([c.id, c.label, c.products.join(" "), c.impact, c.desc].join(" ")));
const safeId = (s) => encodeURIComponent(s).replace(/[^a-zA-Z0-9_-]/g, "_");
const fmt = (n) => n.toLocaleString("fr-FR");

// Filtrage + comptages de toutes les facettes + aperçu en un seul passage sur S.view.cves
function evaluate(p) {
  const words = [...new Set(plain(p.get("q") || "").split(/\s+/).filter(Boolean))];
  const lvlRaw = p.get("lvl") || "";
  const lvl = lvlRaw ? +lvlRaw : 0;
  const prod = p.get("prod") || "";
  const per = Number(p.get("per"));
  const now = Date.now();
  const since1 = new Date(now - 864e5).toISOString();
  const since7 = new Date(now - 7 * 864e5).toISOString();
  const since30 = new Date(now - 30 * 864e5).toISOString();
  const since90 = new Date(now - 90 * 864e5).toISOString();
  const since = per === 1 ? since1 : per === 7 ? since7 : per === 30 ? since30 : per === 90 ? since90 : "";
  const st = p.get("st") || "";
  const kev = Boolean(p.get("kev"));
  const rem = Boolean(p.get("rem"));
  const start = Number(p.get("from"));
  const end = Number(p.get("until"));
  const noMs = p.has("noms");
  const todo = new Set(S.view.todo);

  const list = [];
  const lvlCounts = { "": 0, 1: 0, 2: 0, 3: 0 };
  const perCounts = { "": 0, 1: 0, 7: 0, 30: 0, 90: 0 };
  const stCounts = { "": 0, todo: 0, done: 0, mute: 0 };
  let kevCount = 0;
  let remCount = 0;
  const sevCounts = { 1: 0, 2: 0, 3: 0 };
  let exploited = 0;
  const prodCounts = new Map();

  for (const c of S.view.cves) {
    if (prod && !c.products.includes(prod)) continue;
    if (noMs && c.products.some((k) => k.startsWith("Microsoft"))) continue;
    if (start) {
      const t = +new Date(c.ts);
      if (!(t >= start && t < end)) continue;
    }
    if (words.length) {
      const hay = text(c);
      let ok = true;
      for (const w of words) {
        if (!hay.includes(w)) { ok = false; break; }
      }
      if (!ok) continue;
    }

    const ts = c.ts || "";
    const isDone = Boolean(c.handled_at);
    const isMuted = S.view.isMuted(c);
    const isTodo = todo.has(c);

    const mLvl = !lvlRaw || c.level === lvl;
    const mPer = !since || ts > since;
    const mSt = !st || (st === "done" ? isDone : st === "mute" ? isMuted : isTodo);
    const mKev = !kev || Boolean(c.kev);
    const mRem = !rem || Boolean(c.remote);

    const miss = (mLvl ? 0 : 1) | (mPer ? 0 : 2) | (mSt ? 0 : 4) | (mKev ? 0 : 8) | (mRem ? 0 : 16);

    if (miss === 0) {
      list.push(c);
      if (c.level === 1 || c.level === 2 || c.level === 3) sevCounts[c.level]++;
      if (c.kev) exploited++;
      const prods = c.products;
      if (prods.length === 1) {
        const k = prods[0];
        prodCounts.set(k, (prodCounts.get(k) || 0) + 1);
      } else if (prods.length > 1) {
        const seen = new Set();
        for (const k of prods) {
          if (!seen.has(k)) {
            seen.add(k);
            prodCounts.set(k, (prodCounts.get(k) || 0) + 1);
          }
        }
      }
    }
    if ((miss & ~1) === 0) {
      lvlCounts[""]++;
      if (c.level === 1 || c.level === 2 || c.level === 3) lvlCounts[c.level]++;
    }
    if ((miss & ~2) === 0) {
      perCounts[""]++;
      if (ts > since90) {
        perCounts[90]++;
        if (ts > since30) {
          perCounts[30]++;
          if (ts > since7) {
            perCounts[7]++;
            if (ts > since1) perCounts[1]++;
          }
        }
      }
    }
    if ((miss & ~4) === 0) {
      stCounts[""]++;
      if (isTodo) stCounts.todo++;
      if (isDone) stCounts.done++;
      if (isMuted) stCounts.mute++;
    }
    if ((miss & ~8) === 0 && c.kev) kevCount++;
    if ((miss & ~16) === 0 && c.remote) remCount++;
  }

  const sortKey = Object.hasOwn(SORTS, p.get("sort")) ? p.get("sort") : "recent";
  list.sort(SORTS[sortKey][1]);

  const topProducts = [...prodCounts.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0], "fr"))
    .slice(0, 5);

  return { words, list, lvlCounts, perCounts, stCounts, kevCount, remCount, sevCounts, exploited, topProducts };
}

// Normalisation sans accents ni casse avec correspondance exacte vers les indices d'origine
function foldWithMap(str) {
  let norm = "";
  const starts = [];
  const ends = [];
  for (let i = 0; i < str.length; ) {
    const cp = str.codePointAt(i);
    const step = cp > 0xffff ? 2 : 1;
    const folded = str.slice(i, i + step).normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
    if (!folded) {
      if (ends.length) ends[ends.length - 1] = i + step;
    } else {
      for (let j = 0; j < folded.length; j++) {
        starts.push(i);
        ends.push(i + step);
      }
      norm += folded;
    }
    i += step;
  }
  return { norm, starts, ends };
}

function highlightNode(node, words) {
  const value = node.nodeValue;
  if (!value) return;
  const { norm, starts, ends } = foldWithMap(value);
  const ranges = [];
  for (const w of words) {
    let from = 0;
    while ((from = norm.indexOf(w, from)) !== -1) {
      const to = from + w.length - 1;
      ranges.push([starts[from], ends[to]]);
      from += w.length;
    }
  }
  if (!ranges.length) return;
  ranges.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const merged = [ranges[0]];
  for (let i = 1; i < ranges.length; i++) {
    const prev = merged[merged.length - 1];
    const curr = ranges[i];
    if (curr[0] <= prev[1]) prev[1] = Math.max(prev[1], curr[1]);
    else merged.push(curr);
  }
  const frag = document.createDocumentFragment();
  let cursor = 0;
  for (const [s, e] of merged) {
    if (s > cursor) frag.append(document.createTextNode(value.slice(cursor, s)));
    frag.append(h("mark", {}, value.slice(s, e)));
    cursor = e;
  }
  if (cursor < value.length) frag.append(document.createTextNode(value.slice(cursor)));
  node.replaceWith(frag);
}

function highlightRows(listEl, words) {
  if (!words.length) return;
  const targets = listEl.querySelectorAll(".name, .impact, .subtitle code");
  for (const el of targets) {
    const nodes = [];
    for (const child of el.childNodes) {
      if (child.nodeType === Node.TEXT_NODE) nodes.push(child);
    }
    for (const n of nodes) highlightNode(n, words);
  }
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
  const results = h("div", { class: "results" });
  const overview = h("section", { class: "ex-overview", "aria-label": "Aperçu des résultats", hidden: true });
  const chipsBar = h("div", { class: "ex-active", role: "region", "aria-label": "Filtres actifs", hidden: true });
  const mobileBar = h("div", { class: "filter-info" });

  let searchInput;
  let prodSelect;
  let sortSelect;
  const toggleBtn = h("button", {
    type: "button",
    id: "filters-toggle",
    "aria-expanded": String(expanded),
    "aria-controls": "ex-panel",
    onclick: () => {
      expanded = !expanded;
      toggleBtn.setAttribute("aria-expanded", String(expanded));
    },
  }, icon("right"), h("span", { id: "filters-toggle-label" }, "Filtres"));
  mobileBar.append(toggleBtn);

  const btnRefs = [];
  const registerBtn = (btn, countEl, getState) => {
    btnRefs.push({ btn, countEl, getState });
    return btn;
  };

  const reset = () => {
    clear();
    S.filters("");
    S.redraw();
    document.getElementById("search")?.focus();
  };

  const set = (k, v) => {
    if (v) p.set(k, v);
    else p.delete(k);
    if (k === "q" && searchInput && searchInput.value !== (v || "")) searchInput.value = v || "";
    if (k === "prod" && prodSelect) prodSelect.value = v || "";
    if (k === "sort" && sortSelect) sortSelect.value = v || "";
    clear();
    S.filters(p.toString());
    draw();
  };

  const removeChip = (chipId, fn) => {
    const ids = [...chipsBar.querySelectorAll("button")].map((b) => b.id);
    const idx = ids.indexOf(chipId);
    fn();
    const after = [...chipsBar.querySelectorAll("button")];
    const target = after[Math.min(idx, after.length - 1)] || document.getElementById("search");
    target?.focus({ preventScroll: true });
  };

  const makeChoiceGroup = (key, label, options, getCount, withDot = false) => {
    const lblId = `lbl-${key}`;
    return h("div", { class: "ex-fgroup", role: "group", "aria-labelledby": lblId },
      h("span", { class: "ex-label", id: lblId }, label),
      h("div", { class: "ex-btns" }, options.map(([val, textLabel]) => {
        const countEl = h("span", { class: "ex-n" }, "0");
        const id = `f-${key}-${val || "all"}`;
        const btn = h("button", {
          type: "button",
          class: "ex-btn",
          id,
          "aria-pressed": "false",
          onclick: () => set(key, val && (p.get(key) || "") === val ? "" : val),
        },
          withDot && val && h("span", { class: `ex-dot l${val}`, "aria-hidden": "true" }),
          h("span", {}, textLabel),
          countEl);
        return registerBtn(btn, countEl, (data) => ({
          pressed: (p.get(key) || "") === val,
          count: getCount(data, val),
        }));
      })));
  };

  const makeToggleBtn = (key, label, getCount) => {
    const countEl = h("span", { class: "ex-n" }, "0");
    const btn = h("button", {
      type: "button",
      class: "ex-btn",
      id: `f-${key}`,
      "aria-pressed": "false",
      onclick: () => set(key, p.get(key) ? "" : "1"),
    }, h("span", {}, label), countEl);
    return registerBtn(btn, countEl, (data) => ({
      pressed: Boolean(p.get(key)),
      count: getCount(data),
    }));
  };

  const drawChips = () => {
    const date = (k) => new Date(+p.get(k) - (k === "until" ? 1 : 0)).toLocaleDateString("fr-FR");
    const chips = [];
    const chip = (id, label, removeFn) => h("button", {
      type: "button",
      class: "ex-chip chip",
      id,
      "aria-label": `Retirer le filtre ${label}`,
      onclick: () => removeChip(id, removeFn),
    }, h("span", {}, label), icon("close"));

    const q = (p.get("q") || "").trim();
    if (q) chips.push(chip("chip-q", `Recherche : ${q}`, () => set("q", "")));
    const lvlVal = p.get("lvl");
    if (lvlVal && LEVELS[lvlVal]) chips.push(chip("chip-lvl", `Gravité : ${LEVELS[lvlVal]}`, () => set("lvl", "")));
    const prodVal = p.get("prod");
    if (prodVal) chips.push(chip("chip-prod", `Produit : ${prodVal}`, () => set("prod", "")));
    const perVal = p.get("per");
    if (perVal && PER_LABELS[perVal]) chips.push(chip("chip-per", `Période : ${PER_LABELS[perVal]}`, () => set("per", "")));
    const stVal = p.get("st");
    if (stVal && ST_LABELS[stVal]) chips.push(chip("chip-st", `Suivi : ${ST_LABELS[stVal]}`, () => set("st", "")));
    if (p.get("kev")) chips.push(chip("chip-kev", "Exploitées", () => set("kev", "")));
    if (p.get("rem")) chips.push(chip("chip-rem", "À distance sans compte", () => set("rem", "")));
    if (p.has("from")) {
      const rangeLabel = p.has("until")
        ? (date("from") === date("until") ? date("from") : `${date("from")} – ${date("until")}`)
        : `À partir du ${date("from")}`;
      chips.push(chip("remove-range", rangeLabel, () => { p.delete("until"); set("from", ""); }));
    }
    if (p.has("noms")) chips.push(chip("remove-ms", "Sans Microsoft", () => set("noms", "")));
    const sortVal = p.get("sort");
    if (sortVal && sortVal !== "recent" && Object.hasOwn(SORTS, sortVal)) {
      chips.push(chip("chip-sort", `Tri : ${SORTS[sortVal][0]}`, () => set("sort", "")));
    }

    const hasAny = chips.length > 0 || p.size > 0;
    chipsBar.hidden = !hasAny;
    chipsBar.replaceChildren();
    if (hasAny) {
      add(chipsBar,
        chips,
        p.size > 0 && h("button", { type: "button", class: "text-button ex-reset", id: "reset", onclick: reset }, "Réinitialiser"));
    }

    const filterCount = [...p.keys()].filter((k) => !["q", "until"].includes(k)).length;
    const toggleLabel = toggleBtn.querySelector("#filters-toggle-label");
    const nextText = `Filtres${filterCount ? ` (${filterCount})` : ""}`;
    if (toggleLabel && toggleLabel.textContent !== nextText) toggleLabel.textContent = nextText;
  };

  const drawOverview = (data) => {
    const total = data.list.length;
    overview.hidden = total === 0;
    overview.replaceChildren();
    if (!total) return;

    const { 3: c3, 2: c2, 1: c1 } = data.sevCounts;
    const barLabel = `Répartition : ${plural(c3, "critique")}, ${plural(c2, "haute")}, ${plural(c1, "moyenne")}`;
    const bar = h("div", { class: "ex-bar", role: "img", "aria-label": barLabel },
      [3, 2, 1].filter((lvl) => data.sevCounts[lvl] > 0).map((lvl) =>
        h("span", { class: `ex-bar-seg l${lvl}`, vars: { "--grow": String(data.sevCounts[lvl]) } })));

    const legend = h("div", { class: "ex-ov-legend" },
      [3, 2, 1].map((lvl) => {
        const n = data.sevCounts[lvl];
        return h("span", { class: `ex-ov-item${n === 0 ? " is-zero" : ""}` },
          h("span", { class: `sev l${lvl}` }, LEVELS[lvl]),
          h("b", {}, fmt(n)));
      }),
      h("span", { class: `ex-ov-kev${data.exploited === 0 ? " is-zero" : ""}` },
        h("strong", {}, fmt(data.exploited)),
        ` ${data.exploited > 1 ? "exploitées" : "exploitée"}`));

    const currentProd = p.get("prod") || "";
    const prods = (data.topProducts.length > 1 || currentProd) && h("div", { class: "ex-ov-prods", role: "group", "aria-labelledby": "lbl-top-prods" },
      h("span", { class: "ex-label", id: "lbl-top-prods" }, "Produits fréquents"),
      h("div", { class: "ex-top-list" }, data.topProducts.map(([prodName, cnt]) => {
        const active = currentProd === prodName;
        return h("button", {
          type: "button",
          class: "ex-top-prod",
          id: `top-prod-${safeId(prodName)}`,
          "aria-pressed": String(active),
          onclick: () => set("prod", active ? "" : prodName),
        }, h("span", { class: "ex-top-name" }, prodName), h("span", { class: "ex-n" }, fmt(cnt)));
      })));

    add(overview, bar, legend, prods);
  };

  const draw = () => {
    if (p.toString() !== last) { shown = PAGE; last = p.toString(); }
    const data = evaluate(p);
    const { list, words } = data;

    // Mise à jour sur place des boutons de filtre : garde le focus et évite de recréer le DOM
    for (const ref of btnRefs) {
      const { pressed, count } = ref.getState(data);
      const nextPressed = String(pressed);
      if (ref.btn.getAttribute("aria-pressed") !== nextPressed) ref.btn.setAttribute("aria-pressed", nextPressed);
      const zero = count === 0 && !pressed;
      if (ref.btn.hasAttribute("data-zero") !== zero) ref.btn.toggleAttribute("data-zero", zero);
      const nextCount = fmt(count);
      if (ref.countEl.textContent !== nextCount) ref.countEl.textContent = nextCount;
    }

    drawChips();
    drawOverview(data);

    const id = (p.get("q") || "").trim().toUpperCase();
    const visible = list.slice(0, shown);
    const ids = visible.map((c) => c.id);
    const selected = ids.filter((k) => selection.has(k)).length;
    const allCheck = h("input", {
      id: "all-visible",
      type: "checkbox",
      checked: ids.length > 0 && selected === ids.length,
      onchange: (e) => toggle(ids, e.target.checked),
    });
    allCheck.indeterminate = selected > 0 && selected < ids.length;

    entries.clear();
    const listEl = h("ul", {}, visible.map((c) => row(c, { variant: "explorer" })));
    highlightRows(listEl, words);

    results.replaceChildren();
    add(results,
      h("div", { class: "columns layout" }, h("div", { class: "column-title" },
        h("p", { role: "status" }, plural(list.length, "faille")),
        list.length > 0 && S.view.canAct && h("label", { class: "check visible", title: "Sélectionner les lignes affichées" }, allCheck, `Tout cocher (${ids.length})`),
        list.length > 0 && h("button", { type: "button", id: "export", class: "text-button", onclick: () => exportCsv(list) }, "Exporter en CSV")),
        h("span", { class: "amount" }, "CVSS"), h("span", { class: "chance" }, "EPSS"), h("span", { class: "due" }, "Signalée"), h("span", { class: "go" })),
      /^CVE-\d{4}-\d{4,}$/.test(id) && !S.view.byId.has(id)
        ? h("p", { class: "empty" }, `${id} n'a pas été retenue par le bot. `, h("a", { href: `#/cve/${id}` }, "Chercher sa fiche sur cve.org"))
        : !list.length && h("p", { class: "empty" }, "Aucune faille ne correspond. Retire un filtre ou change la recherche."),
      listEl,
      list.length > shown && h("button", {
        type: "button",
        id: "ex-more",
        class: "more",
        onclick: () => {
          const next = list[shown];
          shown += PAGE;
          draw();
          document.getElementById(`row-${next.id}`)?.focus({ preventScroll: true });
        },
      }, `Afficher plus (${fmt(list.length - shown)} restantes)`));
    mirror();
  };

  let timer;
  const products = [...new Set([...S.view.cves.flatMap((c) => c.products), ...S.view.watchlist.products.map((x) => x.name)])].sort((a, b) => a.localeCompare(b));

  searchInput = h("input", {
    type: "search",
    id: "search",
    value: p.get("q") || "",
    placeholder: "Produit, CVE, type de faille…",
    autocomplete: "off",
    oninput: (e) => {
      clearTimeout(timer);
      if (e.target.value) p.set("q", e.target.value);
      else p.delete("q");
      S.filters(p.toString());
      timer = setTimeout(() => {
        if (e.target.isConnected && !document.body.classList.contains("with-panel")) {
          clear();
          draw();
        }
      }, 120);
    },
  });

  prodSelect = h("select", { id: "f-prod", onchange: (e) => set("prod", e.target.value) },
    [["", "Tous"], ...products.map((x) => [x, x])].map(([v, t]) => h("option", { value: v, selected: (p.get("prod") || "") === v }, t)));

  sortSelect = h("select", { id: "f-sort", onchange: (e) => set("sort", e.target.value) },
    Object.entries(SORTS).map(([k, v]) => {
      const val = k === "recent" ? "" : k;
      return h("option", { value: val, selected: (p.get("sort") || "") === val }, v[0]);
    }));

  const groups = h("div", { class: "ex-groups" },
    makeChoiceGroup("lvl", "Gravité", LVL_OPTIONS, (d, v) => d.lvlCounts[v], true),
    makeChoiceGroup("per", "Période", PER_OPTIONS, (d, v) => d.perCounts[v]),
    makeChoiceGroup("st", "Suivi", ST_OPTIONS, (d, v) => d.stCounts[v]),
    h("div", { class: "ex-fgroup", role: "group", "aria-labelledby": "lbl-crit" },
      h("span", { class: "ex-label", id: "lbl-crit" }, "Critères"),
      h("div", { class: "ex-btns" },
        makeToggleBtn("kev", "Exploitées", (d) => d.kevCount),
        makeToggleBtn("rem", "À distance sans compte", (d) => d.remCount))));

  const selects = h("div", { class: "ex-selects" },
    h("label", { class: "field", for: "f-prod" }, "Produit", prodSelect));

  const panel = h("div", { class: "ex-panel", id: "ex-panel" }, selects, groups);

  const tools = h("div", { class: "tools" },
    h("div", { class: "titlebar" }, h("h1", {}, "Explorer"), h("span", { class: "total", title: "Failles enregistrées par le bot" }, fmt(S.view.cves.length))),
    h("form", { class: "ex-filters", role: "search", onsubmit: (e) => e.preventDefault() },
      h("div", { class: "find" }, icon("search"), h("label", { class: "sr-only", for: "search" }, "Rechercher"), searchInput),
      h("div", { class: "ex-bar-row" }, mobileBar, h("label", { class: "sort", for: "f-sort" }, h("span", { class: "sr-only" }, "Trier par"), sortSelect)),
      panel),
    chipsBar);
  panel.append(overview);
  layout(root, tools, results);
  document.getElementById("rows").parentElement.append(selectionBar());
  draw();
}
