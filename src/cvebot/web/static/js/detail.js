// Fiche d'une CVE, en panneau au-dessus de l'écran courant
import { h, icon, plural } from "./dom.js";
import { S, act, api } from "./store.js";
import { overview, remedy, references } from "./fiche.js";
import { markDone, mute, sev } from "./rows.js";
import { excludeButton } from "./exclude.js";
import { versionInput } from "./versions.js";

const root = document.getElementById("panel");
let current = null;
let detail = null;
let error = null;
let tour = null;
let returnTo = null;
let over = false; // revue arrivée au bout : le bilan remplace la fiche
const app = document.getElementById("app");

export function close() {
  const origin = returnTo;
  returnTo = null;
  if (origin) queueMicrotask(() => (document.getElementById(origin) || document.getElementById("now-title"))?.focus());
  current = detail = error = tour = null; over = false;
  root.replaceChildren();
  app.inert = false;
  document.body.classList.remove("with-panel");
}

export function review(list, origin = null) {
  if (!list.length) return;
  returnTo = origin;
  tour = list.map(c => c.id);
  location.hash = `#/cve/${tour[0]}`;
}

// Un seul retrait peut écarter plusieurs fiches de la revue.
const fate = (id) => {
  const c = S.view.byId.get(id);
  if (c?.handled_at) return "done";
  if (c && S.view.isMuted(c)) return "mute";
  return S.view.todo.some(x => x.id === id) ? "" : "out";
};

// En revue : applique la décision puis avance. Faux hors revue, l'appelant agit alors lui-même.
export function decide(type) {
  if (!tour || over || !current) return false;
  const id = current;
  if (fate(id)) { advance(); return true; }
  (type === "done" ? markDone([id]) : mute([id], id)).then((ok) => { if (ok && tour && current === id) advance(); });
  return true;
}

function advance() {
  const at = tour.indexOf(current);
  const next = tour.slice(at + 1).find((id) => !fate(id));
  if (next) return go(next);
  over = true;
  root.replaceChildren(); draw();
  document.getElementById("cve-title")?.focus({ preventScroll: true });
}

function go(id) {
  history.replaceState(null, "", `#/cve/${id}`);
  if (over) { over = false; current = null; }
  open(id);
}

export function step(delta) {
  if (!current) return false;
  if (over) { if (delta < 0) go(current); return true; }
  const ids = tour || [...app.querySelectorAll("[data-row]")].map(r => r.dataset.row);
  const index = ids.indexOf(current);
  const id = ids[index + delta];
  if (index >= 0 && id) {
    go(id);
  }
  return true;
}

const tally = () => {
  const states = tour.map(fate);
  return ["done", "mute", "out", ""].map(f => states.filter(s => s === f).length);
};

function controls(id) {
  const n = tour.indexOf(id);
  const [done, muted, out] = tally();
  const decided = done + muted + out;
  return h("div", { class:"review", role:"group", "aria-label":"Revue des failles" },
    h("button", { id:"prev", disabled:n===0, onclick:()=>step(-1), "aria-label":"Précédente (k)" }, icon("chevron")),
    h("span", {role:"status"}, `Revue ${n+1} / ${tour.length}`, decided > 0 && h("small", {}, plural(decided, "décidée"))),
    h("button", { id:"next", disabled:n===tour.length-1, onclick:()=>step(1), "aria-label":"Suivante (j)" }, icon("chevron")));
}

// Un trait par faille : plein = traitée, creux = sourdine, haut = fiche ouverte
const progress = (id) => h("div", { class: "progress", "aria-hidden": "true", vars: { "--steps": tour.length } },
  tour.map((k) => h("i", { class: `${fate(k)}${k === id ? " here" : ""}` })));

function bilan() {
  const [done, muted, out, left] = tally();
  const rest = tour.filter((id) => !fate(id));
  return h("aside", { class: "sheet bilan", role: "dialog", "aria-labelledby": "cve-title" },
    h("div", { class: "sheethead" }, h("span", {}, "Bilan de la revue"), h("a", { id: "sheet-close", class: "iconbtn", href: S.back || "#/a-traiter", "aria-label": "Fermer la revue" }, icon("close"))),
    h("h2", { id: "cve-title", tabindex: "-1" }, left ? `Il reste ${plural(left, "faille")} à décider` : "Tout est décidé"),
    progress(null),
    h("ul", { class: "tally" }, [[done, "traitée"], [muted, "en sourdine", "en sourdine"], [left, "laissée"], ...(out ? [[out, "hors liste", "hors liste"]] : [])].map(([n, one, many = one + "s"]) => h("li", {}, h("strong", {}, n), n > 1 ? many : one))),
    done + muted + out > 0 && h("p", { class: "hint" }, "Le bot applique tes choix à son prochain passage. Tu peux les annuler dans Santé d'ici là."),
    h("div", { class: "actions" },
      left > 0 && h("button", { id: "again", class: "primary", onclick: () => { tour = rest; go(rest[0]); } }, icon("play"), `Revoir ${left > 1 ? `les ${left} laissées` : "la faille laissée"}`),
      h("button", { id: "end", onclick: () => { location.hash = S.back || "#/a-traiter"; } }, "Revenir à la liste")));
}

root.addEventListener("click", e => {
  if (e.target === root) location.hash = S.back || "#/a-traiter";
});

export async function open(id) {
  if (current === id) return;
  if (tour && !tour.includes(id)) tour = null;
  app.inert = true;
  current = id; detail = error = null;
  document.body.classList.add("with-panel");
  draw();
  document.getElementById("cve-title")?.focus({preventScroll:true});
  try {
    const { data } = await api("GET", `/api/cve/${id}`);
    if (current === id) detail = data;
  } catch (e) { if (current === id) error = e.message; }
  if (current === id) draw();
}

export function draw() {
  if (!current || !S.view) return;
  const keep = document.getElementById("version-box"); // une version saisie survit à la mise à jour
  const focused = document.activeElement?.id;
  const same = root.querySelector("code")?.textContent === current;
  const opened = same ? [...root.querySelectorAll("details[open] > summary")].map(s => s.id) : [];
  const caret = same && focused === "version" && [document.activeElement.selectionStart,document.activeElement.selectionEnd];
  const top = (same || over) && root.querySelector(".sheetbody, .sheet.bilan")?.scrollTop;
  const restoreFocus = root.contains(document.activeElement) && (same || over);
  root.replaceChildren(over ? bilan() : view(keep));
  for (const id of opened) document.getElementById(id)?.parentElement.setAttribute("open", "");
  if (top) root.querySelector(".sheetbody, .sheet.bilan").scrollTop = top;
  if (restoreFocus) (document.getElementById(focused) || document.getElementById("cve-title")).focus({ preventScroll: true });
  if (caret) document.getElementById("version")?.setSelectionRange(...caret);
}

function versionForm(id) {
  const out = h("div", { role: "status" });
  let request = 0;
  return h("div", { id: "version-box", "data-for": id },
    h("form", { class: "inline", oninput:() => { request++; out.replaceChildren(); }, onsubmit: async (e) => {
      e.preventDefault();
      const currentRequest = ++request;
      const version = e.target.elements.version.value.trim();
      out.replaceChildren(h("p", {}, "Vérification…"));
      try {
        const { data } = await api("POST", "/api/check-version", { cve: id, version });
        if (currentRequest !== request) return;
        const title = { affected: `${version} est touchée`, safe: `${version} n'est pas touchée`, unknown: `Impossible de trancher pour ${version}` }[data.status];
        out.replaceChildren(h("div", { class: `verdict ${data.status}` }, h("strong", {}, title), h("p", {}, data.message), data.status !== "safe" && data.action && h("p", {}, data.action)));
      } catch (x) { if (currentRequest === request) out.replaceChildren(h("p", { class: "bad" }, x.message)); }
    } }, h("label", { class: "field" }, "Version installée", versionInput("version")), h("button", {id:"verify"}, "Vérifier")),
    out, h("p", { class: "hint" }, "La version n'est ni enregistrée ni publiée."));
}

function decisions(c, muted) {
  const id = current;
  const state = tour && fate(id);
  const can = c && S.view.canAct;
  if (!tour && !can) return null;
  const exclude = state !== "out" && excludeButton(c, "d-exclude", () => {
    if (current !== id) return;
    if (tour && !over) advance();
    else document.getElementById("cve-title")?.focus();
  });
  return h("div", { class: "decide", role: "group", "aria-label": "Décision" },
    can && (!state || state === "done") && (c.handled_at ?
      h("button", { id: "d-done", onclick: () => act("undo", [id], null, `${id} de nouveau à traiter`) }, "Rouvrir") :
      h("button", { id: "d-done", class: "primary", title: "Raccourci : t", "aria-keyshortcuts": "t",
        onclick: () => tour ? decide("done") : markDone([id]) }, icon("check"), "Traité")),
    can && (!state || (state === "mute" && c.muted_until)) && (c.muted_until && muted ?
      h("button", { id: "d-mute", onclick: () => act("unmute", [id], null, "Sourdine levée", ["mute", 7]) }, "Réactiver") :
      h("button", { id: "d-mute", title: "Raccourci : s", "aria-keyshortcuts": "s", "aria-haspopup": "dialog",
        onclick: () => tour ? decide("mute") : mute([id], id) }, icon("bell"), "Sourdine")),
    tour && h("button", { id: "d-skip", class: "skipto", onclick: advance }, state ? "Suivante" : "Plus tard", icon("chevron")),
    exclude);
}

function view(keep) {
  const id = current;
  const c = S.view.byId.get(id);
  const d = detail;
  const level = c?.level || d?.level;
  const muted = c && S.view.isMuted(c);
  const form = d?.version_check && (keep?.dataset.for === id ? keep : versionForm(id));
  return h("aside", { class: "sheet fiche", role: "dialog", "aria-labelledby": "cve-title" },
    h("div", { class: "sheethead" },
      h("div", { class: "identity" }, h("code", {}, id), level && sev(level)),
      tour && controls(id),
      h("a", { id:"sheet-close", class: "iconbtn", href: S.back || "#/a-traiter", "aria-label": "Fermer la fiche" }, icon("close"))),
    tour && progress(id),
    h("div", { class: "sheetbody", id: "sheet-body", tabindex: "0", role: "region", "aria-label": "Fiche de la faille" },
      overview(c, d, id),
      h("p", { class: "states" },
        c?.handled_at && h("span", {}, icon("check"), "Traitée"), muted && h("span", {}, icon("bell"), "En sourdine"),
        c?.pending && h("span", {}, "En attente du bot"), d && !d.tracked && h("span", {}, "Produit non suivi"),
        !S.view.canAct && h("span", {}, "Lecture seule"),
        (tour ? fate(id) === "out" : !c) && h("span", {}, "Cette faille est hors de la liste à traiter.")),
      remedy(c, d, error, form), references(c, d)),
    decisions(c, muted));
}
