// Fiche d'une CVE, en panneau au-dessus de l'écran courant
import { h, icon, day, link, name, percent, plural, score } from "./dom.js";
import { S, act, api } from "./store.js";
import { DUE } from "./deadline.js";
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
const progress = (id) => h("div", { class: "progress", "aria-hidden": "true" }, tour.map((k) => h("i", { class: `${fate(k)}${k === id ? " here" : ""}` })));

function bilan() {
  const [done, muted, out, left] = tally();
  const rest = tour.filter((id) => !fate(id));
  return h("aside", { class: "sheet", role: "dialog", "aria-labelledby": "cve-title" },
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
  if (root.firstChild) root.firstChild.scrollTop = 0;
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
  const english = same && root.querySelector("details[open]");
  const caret = same && focused === "version" && [document.activeElement.selectionStart,document.activeElement.selectionEnd];
  const top = root.firstChild?.scrollTop || 0;
  if (over) {
    root.replaceChildren(bilan());
    if (focused && focused !== "cve-title") document.getElementById(focused)?.focus({ preventScroll: true });
    return;
  }
  root.replaceChildren(view(keep));
  if (english) root.querySelector("details")?.setAttribute("open","");
  root.firstChild.scrollTop = top;
  if (same && focused && root.contains(document.getElementById(focused))) document.getElementById(focused).focus({ preventScroll: true });
  if (caret) document.getElementById("version")?.setSelectionRange(...caret);
}

function versionForm(id) {
  const out = h("div", { role: "status" });
  let request = 0;
  return h("section", { id: "version-box", "data-for": id }, h("h3", {}, "Ma version est-elle touchée ?"),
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
    } }, h("label", { class: "field" }, "Version installée", versionInput("version")), h("button", {id:"verify",class:"primary"}, "Vérifier")),
    out, h("p", { class: "hint" }, "La version n'est ni enregistrée ni publiée."));
}

function view(keep) {
  const id = current;
  const c = S.view.byId.get(id);
  const d = detail;
  const base = d || c;
  const level = c?.level || d?.level;
  const kev = d ? d.exploited || c?.kev : c?.kev;
  const muted = c && S.view.isMuted(c);
  const fact = (k, v) => v && [h("dt", {}, k), h("dd", {}, v)];
  const now = d ? d.priority : "";
  const action = (d?.action || c?.fix || "").replace(DUE, "");
  const due = c?.fix.match(DUE)?.[1];
  const revised = d?.kev?.due_date && due && d.kev.due_date !== due;
  const exclude = excludeButton(c, "d-exclude", () => {
    if (current !== id) return;
    if (tour && !over) advance();
    else document.getElementById("cve-title")?.focus();
  });
  return h("aside", { class: "sheet", role: "dialog", "aria-labelledby": "cve-title" },
    h("div", { class: "sheethead" }, h("code", {}, id), tour && controls(id), h("a", { id:"sheet-close", class: "iconbtn", href: S.back || "#/a-traiter", "aria-label": "Fermer la fiche" }, icon("close"))),
    h("h2", { id: "cve-title", tabindex: "-1" }, base ? `${d ? d.label : name(c)}${base.impact ? ` : ${base.impact}` : ""}` : id),
    tour && progress(id),
    base && h("p", { class: "meta" }, sev(level), h("span", {}, `CVSS ${score(base.cvss)}`), kev && h("strong", { class: "kev" }, "Exploitée"),
      c?.handled_at && h("span", { class: "state" }, "Traitée"), muted && h("span", { class: "state" }, "En sourdine"), c?.pending && h("span", { class: "state wait" }, "en attente du bot"),
      d && !d.tracked && h("span", { class: "state" }, "produit non suivi")),
    !tour && c && S.view.canAct && h("div", { class: "actions" },
      c.handled_at ? h("button", { id: "d-done", onclick: () => act("undo", [id], null, `${id} de nouveau à traiter`) }, "Rouvrir") : h("button", { id: "d-done", class: "primary", onclick: () => markDone([id]) }, "Marquer traité"),
      c.muted_until && muted ? h("button", { id: "d-mute", onclick: () => act("unmute", [id], null, "Sourdine levée", ["mute", 7]) }, "Réactiver") : h("button", { id: "d-mute", onclick: () => mute([id], id) }, "Sourdine"),
      exclude),
    tour && (fate(id) === "out" ? h("p", { class: "hint" }, "Cette faille est sortie de la liste à traiter.") : exclude),
    error && h("p", { class: "bad", role: "alert" }, `Fiche complète indisponible : ${error}`),
    !d && !error && h("p", { class: "loading", role: "status" }, "Lecture de la fiche sur cve.org…"),
    d?.version_check && (keep?.dataset.for === id ? keep : versionForm(id)),
    base && h("section", { class: "do" }, h("h3", {}, "À faire"), h("dl", { class: "facts" },
      fact("Quand", now && now[0].toUpperCase() + now.slice(1)), fact("Quoi", action), fact("En attendant", d?.shield),
      fact("Échéance CISA", revised ? `La fiche indique le ${day(d.kev.due_date)}, l’alerte le ${day(due)}. Vérifie la date auprès de la CISA.` : (d?.kev?.due_date || due) && day(d?.kev?.due_date || due)),
      d?.kev?.ransomware && fact("Attention", "utilisée par des ransomwares"),
      fact("Versions touchées", d?.versions.length > 0 && d.versions.join(" ; ")), fact("Lire ta version", d?.check && h("code", {}, d.check)))),
    base && h("section", {}, h("h3", {}, "Description"), h("p", { class: "desc", lang: base.lang }, d ? d.description : c.desc),
      d && d.lang === "fr" && d.description_en && h("details", {}, h("summary", {id:"english"}, "Texte original en anglais"), h("p", { lang: "en" }, d.description_en))),
    d && h("section", {}, h("h3", {}, "Détails techniques"), h("dl", { class: "facts" },
      fact("Accès", d.access), fact("Exploit public", d.exploit_public ? "oui" : "aucun connu"), fact("Probabilité d'exploitation", d.epss != null && percent(d.epss)),
      fact("CWE", d.cwes.join(", ")), fact("Vecteur", d.cvss_vector && h("code", { class: "wrap" }, d.cvss_vector)), fact("Signalée le", c?.ts && day(c.ts)), fact("Publiée le", d.published && day(d.published)), fact("Modifiée le", d.modified && day(d.modified)))),
    d?.links.length > 0 && h("section", {}, h("h3", {}, "Liens"), h("ul", { class: "links" }, d.links.map((l) => h("li", {}, link(l.url, l.label))))),
    tour && c && h("div", { class: "decide", role: "group", "aria-label": "Décision" },
      S.view.canAct && !fate(id) && [
        h("button", { id: "d-done", class: "primary", title: "Raccourci : t", onclick: () => decide("done") }, icon("check"), "Traité"),
        h("button", { id: "d-mute", title: "Raccourci : s", onclick: () => decide("mute") }, icon("bell"), "Sourdine")],
      S.view.canAct && fate(id) === "done" && h("button", { id: "d-done", onclick: () => act("undo", [id], null, `${id} de nouveau à traiter`) }, "Rouvrir"),
      S.view.canAct && fate(id) === "mute" && c.muted_until && h("button", { id: "d-mute", onclick: () => act("unmute", [id], null, "Sourdine levée", ["mute", 7]) }, "Réactiver"),
      h("button", { id: "d-skip", class: "skipto", onclick: advance }, fate(id) ? "Suivante" : "Plus tard", icon("chevron"))));
}
