// Fiche d'une CVE : aperçu à côté de la liste, ou pleine page (adresse #/cve/…) et revue
import { h, icon, name, plural, score, toast, LEVELS } from "./dom.js";
import { S, act, api } from "./store.js";
import { product, productOf, summary, correction, installed, references } from "./fiche.js";
import { markDone, mute, GENERIC } from "./rows.js";
import { excludeButton } from "./exclude.js";
import { versionInput, verifyUpdate } from "./versions.js";
import { pager, currentId, currentKey, select, mirror } from "./split.js";
import { enter } from "./motion.js";
import { DUE } from "./deadline.js";

const root = document.getElementById("panel");
const app = document.getElementById("app");
let current = null;
let tour = null;
let returnTo = null;
let context = null; // { ids, product, group } de la ligne d'où l'on vient
let over = false;   // revue arrivée au bout : le bilan remplace la fiche
let side = null;    // boîte de l'aperçu
let sideCtx = null;

// Une lecture par faille et par minute ; l'aperçu et la pleine page la partagent
const cache = new Map();
function load(id) {
  let e = cache.get(id);
  // Un échec est gardé aussi : sans cela l'affichage de l'erreur relancerait la lecture en boucle
  if (e && (e.pending || Date.now() - e.at < 6e4)) return e;
  e = { d: e?.d || null, error: null, pending: true, at: Date.now() };
  cache.set(id, e);
  api("GET", `/api/cve/${id}`).then(({ data }) => { e.d = data; }, (x) => { e.error = x.message; }).finally(() => {
    e.pending = false; e.at = Date.now();
    if (cache.get(id) !== e) return;
    if (current === id) draw();
    else if (!current && currentId() === id) paintPreview();
  });
  return e;
}
export const forgetSheets = () => cache.clear();

/* ---------- Aperçu à côté de la liste ---------- */

let wait;
export function preview(box, ctx, changed) {
  side = box; sideCtx = ctx;
  if (!box) return;
  paintPreview();
  if (changed) enter(box.querySelector(".sheet"), 0, 6);
}

function paintPreview() {
  if (!side?.isConnected) return;
  // La pleine page est ouverte : pas de doublon d'identifiants dans la page
  if (current) return side.replaceChildren();
  if (!sideCtx || !S.view) return side.replaceChildren(h("p", { class: "empty" }, "Aucune faille sélectionnée."));
  const id = sideCtx.ids[sideCtx.at];
  clearTimeout(wait);
  let entry = cache.get(id);
  if (!entry) wait = setTimeout(() => { if (side?.isConnected && !current && currentId() === id) { load(id); } }, 120);
  else entry = load(id);
  const c = S.view.byId.get(id);
  const d = entry?.d;
  const focused = side.contains(document.activeElement) ? document.activeElement.id : null;
  const same = side.dataset.id === id;
  const keep = same ? side.querySelector("#version-box") : null;
  const draft = keep?.querySelector("input");
  const caret = draft && focused === "version" ? [draft.selectionStart, draft.selectionEnd] : null;
  const opened = same ? [...side.querySelectorAll("details[open] > summary")].map((s) => s.id) : [];
  const top = same ? side.querySelector(".scroll")?.scrollTop : 0;
  side.dataset.id = id;
  side.replaceChildren(
    h("div", { class: "panelhead" }, product(c, d, id),
      sideCtx.ids.length > 1 && pager(sideCtx.at, sideCtx.ids.length),
      h("a", { class: "glyph", id: "expand", href: `#/cve/${id}`, "aria-label": "Ouvrir la fiche en pleine page", title: "Ouvrir la fiche (Entrée)", onclick: () => { context = sideCtx; } }, icon("expand"))),
    h("div", { class: "scroll", "data-scroll": "" }, h("article", { class: "sheet" },
      summary(c, d, id),
      states(c, d),
      correction(c, d, entry?.error),
      installed(d, d?.version_check && (keep?.dataset.for === id ? keep : versionForm(id))),
      references(c, d),
      related(id, sideCtx, (other) => select(currentKey(), sideCtx.ids.indexOf(other))))),
    decisions(id, c, sideCtx, false) || "");
  for (const s of opened) side.querySelector(`#${s}`)?.parentElement.setAttribute("open", "");
  if (top) side.querySelector(".scroll").scrollTop = top;
  if (focused) document.getElementById(focused)?.focus({ preventScroll: true });
  if (caret) document.getElementById("version")?.setSelectionRange(...caret);
}

/* ---------- Pleine page ---------- */

export const setContext = (ctx) => { context = ctx; };
export const isOpen = () => Boolean(current);
export const openId = () => current;

export function close() {
  const origin = returnTo;
  returnTo = null;
  if (origin) queueMicrotask(() => (document.getElementById(origin) || document.getElementById("now-title"))?.focus());
  current = tour = context = null; over = false;
  root.replaceChildren();
  app.classList.remove("reading");
  document.body.classList.remove("with-panel");
  const main = document.getElementById("contenu");
  if (main) main.inert = false;
}

export function review(list, origin = null) {
  if (!list.length) return;
  returnTo = origin;
  tour = list.map((c) => c.id);
  location.hash = `#/cve/${tour[0]}`;
}

// Un seul retrait peut écarter plusieurs fiches de la revue.
const fate = (id) => {
  const c = S.view.byId.get(id);
  if (c?.handled_at) return "done";
  if (c && S.view.isMuted(c)) return "mute";
  return S.view.todo.some((x) => x.id === id) ? "" : "out";
};

// Raccourcis t et s. Vrai si la fiche (pleine page) a pris la décision en charge.
export function decide(type) {
  if (!current || over) return false;
  const id = current;
  const c = S.view.byId.get(id);
  if (!c) return true;
  if (tour && fate(id)) { advance(); return true; }
  (type === "done" ? markDone([id]) : mute([id], id)).then((ok) => { if (ok && tour && current === id) advance(); });
  return true;
}

function advance() {
  const at = tour.indexOf(current);
  const next = tour.slice(at + 1).find((id) => !fate(id));
  if (next) return go(next, 1);
  over = true;
  root.replaceChildren(); draw();
  enter(root.firstChild, 0, 9);
  document.getElementById("cve-title")?.focus({ preventScroll: true });
}

function go(id, dir = 0) {
  history.replaceState(null, "", `#/cve/${id}`);
  if (over) { over = false; current = null; }
  open(id);
  if (dir) enter(root.querySelector(".sheet"), 26 * dir, 0);
}

const siblings = () => tour || context?.ids || [current];

export function step(delta) {
  if (!current) return false;
  if (over) { if (delta < 0) go(current, -1); return true; }
  const ids = siblings();
  const id = ids[ids.indexOf(current) + delta];
  if (ids.includes(current) && id) go(id, delta);
  return true;
}

// Sans ligne d'origine (recherche, adresse) : les failles à traiter du même logiciel
function contextFor(id) {
  if (context?.ids.includes(id)) return context;
  const c = S.view.byId.get(id);
  const todo = c ? S.view.todo.filter((x) => name(x) === name(c)) : [];
  const ids = todo.some((x) => x.id === id) ? todo.map((x) => x.id) : [id];
  return { ids, product: c ? name(c) : id, group: ids.length > 1 };
}

const tally = () => {
  const states = tour.map(fate);
  return ["done", "mute", "out", ""].map((f) => states.filter((s) => s === f).length);
};

// Un trait par faille : plein = traitée, creux = sourdine, haut = fiche ouverte
const progress = (id) => h("div", { class: "progress", "aria-hidden": "true", vars: { "--steps": tour.length } },
  tour.map((k) => h("i", { class: `${fate(k)}${k === id ? " here" : ""}` })));

const closer = (label) => h("a", { id: "sheet-close", class: "glyph", href: S.back || "#/a-traiter", "aria-label": label }, icon("close"));

function head(id) {
  const ids = siblings();
  const at = ids.indexOf(id);
  const decided = tour ? tally().slice(0, 3).reduce((a, b) => a + b, 0) : 0;
  const label = { "#/explorer": "Explorer", "#/tendances": "Tendances", "#/watchlist": "Suivi", "#/sante": "Santé" }[(S.back || "").split("?")[0]] || "À traiter";
  return h("div", { class: "panelhead" },
    h("a", { class: "back", id: "sheet-back", href: S.back || "#/a-traiter" }, icon("back"), label),
    tour && h("span", { class: "reviewing", role: "status" }, `Revue ${at + 1} / ${tour.length}`, decided > 0 && h("small", {}, plural(decided, "décidée"))),
    ids.length > 1 && h("div", { class: "pager" },
      h("button", { class: "glyph", id: "prev", disabled: at <= 0, onclick: () => step(-1), "aria-label": "Faille précédente (k)" }, icon("left")),
      !tour && h("span", { class: "position" }, `${at + 1} / ${ids.length}`),
      h("button", { class: "glyph", id: "next", disabled: at === ids.length - 1, onclick: () => step(1), "aria-label": "Faille suivante (j)" }, icon("right"))),
    closer("Fermer la fiche"));
}

function bilan() {
  const [done, muted, out, left] = tally();
  const rest = tour.filter((id) => !fate(id));
  return h("aside", { class: "fiche bilan", role: "dialog", "aria-labelledby": "cve-title" },
    h("div", { class: "panelhead" }, h("span", { class: "reviewing" }, "Bilan de la revue"), closer("Fermer la revue")),
    h("div", { class: "scroll", "data-scroll": "" }, h("div", { class: "sheet narrow" },
      h("h2", { id: "cve-title", tabindex: "-1" }, left ? `Il reste ${plural(left, "faille")} à décider` : "Tout est décidé"),
      progress(null),
      h("ul", { class: "tally" }, [[done, "traitée"], [muted, "en sourdine", "en sourdine"], [left, "laissée"], ...(out ? [[out, "hors liste", "hors liste"]] : [])]
        .map(([n, one, many = one + "s"]) => h("li", {}, h("strong", {}, n), ` ${n > 1 ? many : one}`))),
      done + muted + out > 0 && h("p", { class: "muted" }, "Le bot applique tes choix à son prochain passage. Tu peux les annuler dans Santé d'ici là."))),
    h("div", { class: "actions" },
      left > 0 && h("button", { id: "again", class: "primary", onclick: () => { tour = rest; go(rest[0]); } }, `Revoir ${left > 1 ? `les ${left} laissées` : "la faille laissée"}`),
      h("button", { id: "end", class: "control", onclick: () => { location.hash = S.back || "#/a-traiter"; } }, "Revenir à la liste")));
}

export function open(id) {
  if (current === id) return;
  if (tour && !tour.includes(id)) tour = null;
  current = id;
  app.classList.add("reading");
  document.body.classList.add("with-panel");
  const main = document.getElementById("contenu");
  if (main) main.inert = true;
  side?.replaceChildren();
  if (cache.get(id)?.error) cache.delete(id); // rouvrir la fiche réessaie
  load(id);
  draw();
  document.getElementById("cve-title")?.focus({ preventScroll: true });
}

export function draw() {
  if (!current) return paintPreview();
  if (!S.view) return;
  const keep = document.getElementById("version-box"); // une version saisie survit à la mise à jour
  const focused = document.activeElement?.id;
  const same = root.dataset.id === current;
  const opened = same ? [...root.querySelectorAll("details[open] > summary")].map((s) => s.id) : [];
  const caret = same && focused === "version" && [document.activeElement.selectionStart, document.activeElement.selectionEnd];
  const top = (same || over) && root.querySelector(".scroll")?.scrollTop;
  const restore = root.contains(document.activeElement) && (same || over);
  root.dataset.id = current;
  root.replaceChildren(over ? bilan() : view(keep));
  for (const id of opened) document.getElementById(id)?.parentElement.setAttribute("open", "");
  if (top) root.querySelector(".scroll").scrollTop = top;
  if (restore) (document.getElementById(focused) || document.getElementById("cve-title")).focus({ preventScroll: true });
  if (caret) document.getElementById("version")?.setSelectionRange(...caret);
}

function view(keep) {
  const id = current;
  const c = S.view.byId.get(id);
  const entry = load(id);
  const d = entry.d;
  const ctx = contextFor(id);
  const form = d?.version_check && (keep?.dataset.for === id ? keep : versionForm(id));
  const label = productOf(c, d, id);
  return h("aside", { class: "fiche", role: "dialog", "aria-labelledby": "cve-title" },
    head(id),
    tour && progress(id),
    h("div", { class: "scroll", id: "sheet-body", "data-scroll": "", tabindex: "0", role: "region", "aria-label": "Fiche de la faille" },
      h("article", { class: "sheet two" },
        h("div", { class: "reading-col" },
          h("h2", { id: "cve-title", tabindex: "-1", class: `product${label.length > 55 ? " long" : ""}` }, product(c, d, id)),
          summary(c, d, id, "h3"),
          states(c, d)),
        h("div", { class: "instructions" },
          correction(c, d, entry.error),
          installed(d, form),
          related(id, ctx, (other) => go(other, ctx.ids.indexOf(other) > ctx.ids.indexOf(id) ? 1 : -1))),
        h("div", { class: "extra" }, references(c, d)))),
    decisions(id, c, ctx, true) || "");
}

/* ---------- Commun ---------- */

function states(c, d) {
  const muted = c && S.view.isMuted(c);
  const list = [c?.handled_at && "Traitée", muted && "En sourdine", c?.pending && "En attente du bot", d && !d.tracked && "Produit non suivi",
    !S.view.canAct && "Lecture seule", (tour && current ? fate(current) === "out" : !c) && "Cette faille est hors de la liste à traiter."].filter(Boolean);
  return list.length > 0 && h("p", { class: "states" }, list.map((x) => h("span", {}, x)));
}

// Les failles du logiciel qui sont encore à traiter, pour les actions de groupe
const remaining = (ids) => { const todo = new Set(S.view.todo.map((c) => c.id)); return ids.map((i) => S.view.byId.get(i)).filter((c) => c && todo.has(c.id)); };

const ticketText = (label, fix, list) => {
  const max = Math.max(...list.map((c) => c.cvss || 0));
  const remote = list.filter((c) => c.remote).length;
  return [`${label} : ${fix ? fix[0].toLowerCase() + fix.slice(1) : "correctif de l'éditeur"}`,
    `${plural(list.length, "faille")}${remote ? `, dont ${remote} à distance sans compte` : ""}${max ? `, CVSS max ${score(max)}` : ""}`,
    ...list.map((c) => `- ${c.id} (${LEVELS[c.level]}, CVSS ${score(c.cvss)})${c.impact ? ` : ${c.impact}` : ""}`)].join("\n");
};

// Correctif le plus fréquent du logiciel, avec sa portée : une version citée ne règle pas forcément tout le lot
function mainFix(list) {
  const counts = new Map();
  for (const c of list) {
    const fix = c.fix.replace(DUE, "").trim();
    if (fix && !GENERIC.test(fix)) counts.set(fix, (counts.get(fix) || 0) + 1);
  }
  if (!counts.size) return null;
  const [fix, n] = [...counts].sort((a, b) => b[1] - a[1])[0];
  return { fix, text: n < list.length ? `${fix} (${plural(n, "faille")} sur ${list.length})` : fix };
}

function related(id, ctx, choose) {
  if (!ctx || ctx.ids.length < 2 || tour) return null;
  const others = ctx.ids.filter((x) => x !== id);
  const list = remaining(ctx.ids);
  const best = mainFix(list);
  const label = ctx.product;
  const ids = list.map((c) => c.id);
  return h("section", { class: "related-group" },
    h("h3", {}, "Autres failles de ce logiciel"),
    best && h("p", { class: "muted" }, best.text),
    h("ul", { class: "siblings" }, others.slice(0, 12).map((x) => {
      const c = S.view.byId.get(x);
      return h("li", {}, h("button", { class: "related", id: `rel-${x}`, type: "button", onclick: () => choose(x) },
        h("code", {}, x), h("span", {}, c?.handled_at ? "Traitée" : c && S.view.isMuted(c) ? "En sourdine" : c?.impact || "Vulnérabilité"), icon("right")));
    })),
    others.length > 12 && h("p", { class: "muted" }, `Et ${plural(others.length - 12, "autre")} : déplie la ligne dans la liste pour les voir.`),
    S.view.canAct && list.length > 1 && h("div", { class: "group-actions" },
      h("button", { class: "control", id: "g-done", type: "button", onclick: () => markDone(ids, `Les ${ids.length} failles de ${label} sortiront de la liste à traiter.`) }, `Marquer les ${ids.length} traitées`),
      h("button", { class: "plain", id: "g-mute", type: "button", onclick: () => mute(ids, `${plural(ids.length, "faille")} de ${label}`) }, "Sourdine pour toutes"),
      h("button", { class: "plain", id: "g-copy", type: "button", onclick: async () => {
        try { await navigator.clipboard.writeText(ticketText(label, best?.fix, list)); toast(`${label} : mise à jour et liste des failles copiées.`); }
        catch { toast("Copie refusée par le navigateur."); }
      } }, "Copier pour un ticket")));
}

function versionForm(id) {
  const out = h("div", { role: "status" });
  let request = 0;
  return h("div", { id: "version-box", "data-for": id },
    h("form", { oninput: () => { request++; out.replaceChildren(); }, onsubmit: async (e) => {
      e.preventDefault();
      const currentRequest = ++request;
      const version = e.target.elements.version.value.trim();
      out.replaceChildren(h("p", {}, "Vérification…"));
      try {
        const { data } = await api("POST", "/api/check-version", { cve: id, version });
        if (currentRequest !== request) return;
        const title = { affected: `${version} est touchée`, safe: `${version} n'est pas touchée`, unknown: `Impossible de trancher pour ${version}` }[data.status];
        out.replaceChildren(h("div", { class: `verdict ${data.status}` }, h("strong", {}, title), h("p", {}, data.message), data.status !== "safe" && data.action && h("p", {}, data.action)));
      } catch (x) { if (currentRequest === request) out.replaceChildren(h("p", { class: "alarm" }, x.message)); }
    } }, h("label", { class: "sr-only", for: "version" }, "Version installée"), versionInput("version"), h("button", { id: "verify", class: "control" }, "Vérifier")),
    out, h("p", { class: "muted small" }, "La version n'est ni enregistrée ni publiée."));
}

// Barre de décision, toujours visible sous la fiche
function decisions(id, c, ctx, full) {
  const state = tour && fate(id);
  const can = c && S.view.canAct;
  if (!tour && !can) return null;
  const muted = c && S.view.isMuted(c);
  const exclude = state !== "out" && excludeButton(c, "d-exclude", () => {
    if (full) { if (current !== id) return; if (tour && !over) advance(); else document.getElementById("cve-title")?.focus(); }
    else mirror();
  });
  // « J'ai mis à jour » porte sur les failles à traiter d'un même logiciel
  const list = ctx?.group && !tour ? remaining(ctx.ids) : [];
  const same = list.length > 0 && new Set(list.map(name)).size === 1;
  const update = can && same && h("button", { id: "d-update", class: "primary", "aria-haspopup": "dialog", "aria-label": `J'ai mis à jour ${name(list[0])}`,
    "aria-keyshortcuts": "e", onclick: () => verifyUpdate({ product: name(list[0]), list }, "d-update") }, icon("check"), "J’ai mis à jour", h("kbd", {}, "E"));
  return h("div", { class: "actions", role: "group", "aria-label": "Décision" },
    update,
    can && (!state || state === "done") && (c.handled_at ?
      h("button", { id: "d-done", class: "control", onclick: () => act("undo", [id], null, `${id} de nouveau à traiter`) }, "Rouvrir") :
      h("button", { id: "d-done", class: update ? "control" : "primary", title: "Raccourci : t", "aria-keyshortcuts": "t",
        onclick: () => tour ? decide("done") : markDone([id]) }, !update && icon("check"), "Traitée")),
    can && (!state || (state === "mute" && c.muted_until)) && (c.muted_until && muted ?
      h("button", { id: "d-mute", class: "control", onclick: () => act("unmute", [id], null, "Sourdine levée", ["mute", 7]) }, "Réactiver") :
      h("button", { id: "d-mute", class: "control", title: "Raccourci : s", "aria-keyshortcuts": "s", "aria-haspopup": "dialog",
        onclick: () => tour ? decide("mute") : mute([id], id) }, "Sourdine")),
    tour && h("button", { id: "d-skip", class: "plain skipto", onclick: advance }, state ? "Suivante" : "Plus tard", icon("right")),
    exclude);
}
