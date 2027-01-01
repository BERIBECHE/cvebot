import { h, icon, ask, age, plural, toast } from "./dom.js";
import { S, api, forget, loadSession, refresh, subscribe } from "./store.js";
import * as detail from "./detail.js";
import * as split from "./split.js";
import { clear, markDone, mute } from "./rows.js";
import * as todo from "./screens/todo.js";
import * as explorer from "./screens/explorer.js";
import * as trends from "./screens/trends.js";
import * as watchlist from "./screens/watchlist.js";
import * as health from "./screens/health.js";
import { palette } from "./quick.js";
import * as visit from "./visit.js";
import * as swipe from "./swipe.js";
import { logo } from "./marks.js";
import { capture, enter, morph } from "./motion.js";

const SCREENS = {
  "a-traiter": ["À traiter", todo], explorer: ["Explorer", explorer], tendances: ["Tendances", trends],
  watchlist: ["Suivi", watchlist], sante: ["Santé", health],
};
const app = document.getElementById("app");
const panel = document.getElementById("panel");
let screen = null;
let params = "";
let main = null;
let drawn = null;
const quick = () => palette(SCREENS, theme, help);
const mac = /Mac/.test(navigator.platform);

function theme() {
  const root = document.documentElement;
  root.dataset.theme = root.dataset.theme === "dark" ? "light" : "dark";
  try { localStorage.setItem("theme", root.dataset.theme); } catch { /* stockage bloqué */ }
  if (S.session?.authenticated) draw();
}

async function logout() {
  try { await api("POST", "/api/logout", {}); } catch (e) { return toast(e.message); }
  S.session.authenticated = false; forget(); draw();
}

function login() {
  document.querySelectorAll("dialog[open]").forEach((d) => d.close());
  document.getElementById("toasts").replaceChildren();
  clear();
  const msg = h("p", { class: "alarm", role: "alert" });
  const input = h("input", { type: "password", id: "password", name: "password", required: true, autocomplete: "current-password" });
  detail.close(); detail.forgetSheets();
  main = null; drawn = null;
  app.className = "gate";
  app.replaceChildren(h("main", { class: "login", id: "contenu" }, h("h1", {}, logo(), "Vigie CVE"), h("p", {}, "Connecte-toi pour voir les failles à traiter."),
    h("form", { onsubmit: async (e) => {
      e.preventDefault();
      const button = e.target.querySelector("button"); button.disabled = true; msg.textContent = "";
      try { await api("POST", "/api/login", { password: input.value }); await start(); } catch (x) { msg.textContent = x.message; input.select(); button.disabled = false; }
    } }, h("label", { class: "field" }, "Mot de passe", input), h("button", { class: "primary" }, "Se connecter"), msg)));
  input.focus();
}

const themeButton = () => {
  const dark = document.documentElement.dataset.theme === "dark";
  return h("button", { type: "button", class: "glyph", id: "theme", title: dark ? "Thème clair" : "Thème sombre", "aria-label": dark ? "Passer au thème clair" : "Passer au thème sombre", onclick: theme }, icon(dark ? "sun" : "moon"));
};

const navLinks = (prefix) => {
  const n = S.view?.todo.length;
  const waiting = S.view?.pending.length;
  return Object.entries(SCREENS).map(([k, [label]]) => h("a", { class: "nav", id: `${prefix}-${k}`, href: `#/${k}`, "aria-current": k === screen && "page" }, label,
    prefix === "menu" && k === "a-traiter" && n > 0 && h("span", { class: "small-count" }, n),
    k === "sante" && waiting > 0 && h("span", { class: "small-count", title: "Actions en attente", "aria-label": `${waiting} en attente` }, waiting)));
};

function menu() {
  const links = h("nav", { class: "menu-list", "aria-label": "Écrans", onclick: (e) => { if (e.target.closest("a")) links.closest("dialog").close(); } }, navLinks("menu"));
  ask("Vigie CVE", h("div", {}, links, h("div", { class: "menu-more" },
    h("button", { type: "button", class: "plain", onclick: () => { links.closest("dialog").close(); help(); } }, "Raccourcis"),
    S.session.auth_required && h("button", { type: "button", class: "plain", id: "menu-logout", onclick: () => { links.closest("dialog").close(); logout(); } }, "Déconnexion"))), []);
}

function bars() {
  const run = S.view?.health.last_run;
  const late = run && Date.now() - new Date(run) > 36e5;
  const top = h("header", { id: "top" },
    h("button", { type: "button", class: "glyph menu-button", id: "menu", "aria-label": "Navigation", "aria-haspopup": "dialog", onclick: menu }, icon("menu")),
    h("a", { class: "brand", id: "brand", href: "#/a-traiter" }, logo(), h("span", {}, "Vigie CVE")),
    h("nav", { class: "main-nav", "aria-label": "Écrans" }, navLinks("nav")),
    h("button", { type: "button", id: "quick", class: "launcher", onclick: quick, "aria-label": "Recherche rapide", "aria-keyshortcuts": "Control+k Meta+k" },
      icon("search"), h("span", {}, "Rechercher…"), h("kbd", {}, mac ? "⌘ K" : "Ctrl K")),
    themeButton(),
    S.session.auth_required && h("button", { type: "button", class: "plain logout", id: "logout", onclick: logout }, "Déconnexion"));
  const status = h("footer", { id: "status" },
    run ? h("a", { href: "#/sante", id: "run", class: late ? "alarm" : "" }, `Dernier passage ${age(run)}`) : h("span", {}),
    S.view?.pending.length > 0 && h("a", { href: "#/sante", id: "waiting" }, plural(S.view.pending.length, "action en attente", "actions en attente")),
    h("div", { class: "hints" }, (screen === "a-traiter" || screen === "explorer") && h("span", { class: "list-hints" }, h("kbd", {}, "↑"), h("kbd", {}, "↓"), "Sélectionner", h("kbd", {}, "↵"), "Ouvrir"),
      h("span", { class: "sheet-hints" }, h("kbd", {}, "Échap"), "Retour", h("kbd", {}, "←"), h("kbd", {}, "→"), "Parcourir"),
      h("button", { type: "button", id: "help", onclick: help }, "Raccourcis ", h("kbd", {}, "?"))));
  return [top, status];
}

// Une actualisation ne doit faire perdre ni la saisie, ni le focus, ni la position
function draw() {
  if (!S.session) return;
  if (!S.session.authenticated) return document.querySelector(".login") ? undefined : login();
  visit.touch();
  const el = document.activeElement;
  const inApp = app.contains(el) && el.id;
  const caret = inApp && el.selectionStart != null && el.type !== "number" ? [el.selectionStart, el.selectionEnd] : null;
  const typed = inApp && el.tagName === "INPUT" && el.type !== "checkbox" && !el.closest("#inspector") ? el.value : null;
  const draft = document.getElementById("add-product")?.value;
  const threshold = document.getElementById("threshold");
  const dirty = threshold && threshold.value !== threshold.dataset.original ? threshold.value : null;
  const opened = main ? [...main.querySelectorAll("details[open]:not(#inspector details)")].map((e) => e.id) : [];
  const positions = main ? [...main.querySelectorAll("#rows, .page[id], .scroll[id]")].map((e) => [e.id, e.scrollTop, e.scrollLeft]) : [];
  const same = drawn === screen;
  const animateRows = same ? capture(main) : null;

  const [top, status] = bars();
  if (!main) {
    app.className = "";
    main = h("main", { id: "contenu", tabindex: "-1" });
    app.replaceChildren(top, main, status);
    main.inert = detail.isOpen();
    app.classList.toggle("reading", detail.isOpen());
  } else {
    document.getElementById("top").replaceWith(top);
    document.getElementById("status").replaceWith(status);
  }
  const inspector = document.getElementById("inspector");
  const read = inspector?.querySelector(".scroll")?.scrollTop; // perdu quand le nœud est déplacé
  const page = h("div", { class: "page", id: "page", "data-scroll": "" });
  const banner = [];
  const wrap = h("div", { class: "screen" });
  drawn = screen;
  main.className = `screen-${screen}`;
  if (!S.view) {
    main.replaceChildren(S.error ? h("div", { class: "empty full" }, h("h1", {}, "Données indisponibles"), h("p", {}, S.error), h("button", { class: "primary", onclick: refresh }, "Réessayer"))
      : h("p", { class: "empty full", role: "status" }, "Chargement des failles…"));
    drawn = null;
    return;
  }
  if (S.stale) banner.push(h("p", { class: "banner", role: "status" }, `Données de ${age(S.view.health.last_run)} : actualisation impossible. ${S.error}`));
  if (!S.view.canAct) {
    clear();
    banner.push(h("p", { class: "banner" }, "Lecture seule : la file d'actions n'est pas joignable. Tu peux toujours utiliser les boutons dans Telegram."));
  }
  const splitScreen = screen === "a-traiter" || screen === "explorer";
  const target = splitScreen ? wrap : page;
  main.replaceChildren(...banner, target);
  SCREENS[screen][1].render(target, params);
  // L'aperçu garde sa saisie et son défilement : on remet l'ancien nœud, split.mirror le met à jour
  const fresh = document.getElementById("inspector");
  if (fresh && inspector && same) fresh.replaceWith(inspector), split.adopt(inspector);
  main.querySelectorAll("button:not([id]), a:not([id]), summary:not([id])").forEach((el, i) => { el.id = `${screen}-control-${i}`; });
  const next = document.getElementById("threshold");
  if (next) {
    next.dataset.original = next.value;
    if (dirty != null) next.value = dirty;
  }
  if (draft && document.getElementById("add-product")) document.getElementById("add-product").value = draft;
  opened.forEach((id) => document.getElementById(id)?.setAttribute("open", ""));
  positions.forEach(([id, t, left]) => { if (same) document.getElementById(id)?.scrollTo(left, t); });
  split.mirror();
  detail.draw();
  if (same && read) { const scroll = document.querySelector("#inspector .scroll"); if (scroll) scroll.scrollTop = read; }
  animateRows?.();
  const again = inApp && document.getElementById(inApp);
  if (again) {
    if (typed != null) again.value = typed;
    again.focus({ preventScroll: true });
    if (caret) again.setSelectionRange?.(...caret);
  }
}
S.redraw = draw;
S.filters = (query) => {
  params = query;
  S.back = `#/${screen}${query ? `?${query}` : ""}`;
  history.replaceState(null, "", S.back);
};

const rowName = (id) => () => (split.wide.matches ? document.querySelector("#inspector .product .name")
  : document.querySelector(`a[data-row="${id}"]`)?.parentElement.querySelector(".name"));
const sheetName = () => document.querySelector("#panel .product .name");

function route() {
  const [path, query = ""] = location.hash.replace(/^#\/?/, "").split("?");
  const [first, id] = path.split("/");
  if (first === "cve" && /^CVE-\d{4}-\d{4,}$/i.test(id || "")) {
    if (!screen) { screen = "a-traiter"; draw(); }
    if (!S.view) return;
    const key = id.toUpperCase();
    if (detail.isOpen()) return detail.open(key);
    morph(rowName(key), () => detail.open(key), sheetName, () => panel.firstChild);
    return;
  }
  const from = location.hash;
  const next = Object.hasOwn(SCREENS, first) ? first : "a-traiter";
  const opened = detail.openId();
  const same = next === screen && query === params;
  S.back = Object.hasOwn(SCREENS, first) ? from : "#/a-traiter";
  if (same && opened && main) {
    const focus = () => (document.querySelector(`a[data-row="${opened}"]`) || document.querySelector("#rows a[aria-current]") || document.getElementById("review-now") || main).focus({ preventScroll: true });
    morph(sheetName, () => { detail.close(); split.mirror(); focus(); }, rowName(opened), () => main);
    return;
  }
  detail.close();
  if (same && main?.childElementCount) return;
  screen = next; params = query; clear();
  document.title = `${SCREENS[screen][0]} · Vigie CVE`;
  draw();
  if (main) { enter(main.lastElementChild, 0, 6); if (!opened) main.focus({ preventScroll: true }); }
}

const HELP = [["⌘ K / Ctrl K", "Recherche rapide"], ["/", "Rechercher dans Explorer"], ["↓ ↑ ou j k", "Faille suivante / précédente"], ["← →", "Faille du même logiciel"], ["Entrée", "Ouvrir la fiche"],
  ["e", "J'ai mis à jour"], ["t", "Marquer traitée (et passer à la suivante en revue)"], ["s", "Mettre en sourdine"], ["r", "Passer les priorités en revue"], ["Échap", "Fermer la fiche"], ["?", "Cette aide"]];
function help() {
  ask("Raccourcis clavier", h("dl", { class: "bindings" }, HELP.map(([k, t]) => [h("dt", {}, h("kbd", {}, k)), h("dd", {}, t)])), []);
}

addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k" && S.session?.authenticated && !document.querySelector("dialog[open]") && !detail.isOpen()) {
    e.preventDefault(); quick(); return;
  }
  if (e.metaKey || e.ctrlKey || e.altKey || !S.view || !S.session.authenticated || document.querySelector("dialog[open]")) return;
  if (e.key === "Escape" && detail.isOpen()) { location.hash = S.back || "#/a-traiter"; return; }
  if (e.target.closest("input, select, textarea") && e.target.type !== "checkbox") return;
  const reading = detail.isOpen();
  const splitScreen = screen === "a-traiter" || screen === "explorer";
  const inList = !reading && splitScreen && (e.target === document.body || e.target === main || e.target.closest("#rows, #inspector .pager"));
  const focused = document.activeElement.closest?.(".row")?.querySelector("a.open");
  const id = split.wide.matches ? split.currentId() : focused?.dataset.row;
  const known = (x) => S.view.canAct && S.view.byId.has(x);
  if (e.key === "/") {
    e.preventDefault();
    if (screen !== "explorer" || reading) { location.hash = screen === "explorer" ? S.back : "#/explorer"; setTimeout(() => document.getElementById("search")?.focus(), 50); } else document.getElementById("search").focus();
  } else if (e.key === "j" || e.key === "k" || (inList && (e.key === "ArrowDown" || e.key === "ArrowUp"))) {
    e.preventDefault();
    const delta = e.key === "j" || e.key === "ArrowDown" ? 1 : -1;
    if (!detail.step(delta) && splitScreen) split.move(delta);
  } else if ((e.key === "ArrowLeft" || e.key === "ArrowRight") && (reading || inList) && !e.target.closest(".ruler")) {
    const delta = e.key === "ArrowRight" ? 1 : -1;
    if (!detail.step(delta) && splitScreen) split.step(delta);
  } else if (e.key === "Enter" && inList && (e.target === document.body || e.target === main) && split.currentId()) {
    detail.setContext(split.currentContext());
    location.hash = `#/cve/${split.currentId()}`;
  } else if (e.key === "e") document.getElementById("d-update")?.click();
  else if (e.key === "r" && !reading) document.getElementById("review-now")?.click();
  else if (e.key === "t") { if (reading) detail.decide("done"); else if (splitScreen && known(id)) markDone([id]); }
  else if (e.key === "s") { if (reading) detail.decide("mute"); else if (splitScreen && known(id)) mute([id], id); }
  else if (e.key === "?") help();
});

document.getElementById("skip").addEventListener("click", (e) => { e.preventDefault(); (detail.isOpen() ? document.getElementById("cve-title") : main)?.focus(); });

async function start() {
  try { await loadSession(); } catch (e) {
    app.className = "gate";
    app.replaceChildren(h("main", { class: "login" }, h("h1", {}, "Vigie CVE"), h("p", { class: "alarm" }, e.message), h("button", { class: "control", onclick: start }, "Réessayer")));
    return;
  }
  if (!S.session.authenticated) return draw();
  // L'écran demandé est choisi avant le chargement ; une fiche s'ouvre par-dessus une fois les données là
  const [path, query = ""] = location.hash.replace(/^#\/?/, "").split("?");
  if (Object.hasOwn(SCREENS, path)) { screen = path; params = query; S.back = location.hash; } else screen ||= "a-traiter";
  document.title = `${SCREENS[screen][0]} · Vigie CVE`;
  draw();
  await refresh();
  if (path.startsWith("cve/")) route();
}
subscribe(draw);
addEventListener("hashchange", () => { if (S.session?.authenticated) route(); });
split.wide.addEventListener("change", () => { if (S.session?.authenticated) draw(); });
const beat = () => { if (S.session?.authenticated && visit.touch()) draw(); };
setInterval(() => { if (!document.hidden && S.session?.authenticated) refresh(); beat(); }, 60000);
document.addEventListener("visibilitychange", beat);
swipe.install(app, panel, detail);
document.addEventListener("visibilitychange", () => { if (!document.hidden && S.session?.authenticated) refresh(); });
start();
