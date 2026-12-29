import { h, icon, ask, age, toast } from "./dom.js";
import { S, api, forget, loadSession, refresh, subscribe } from "./store.js";
import * as detail from "./detail.js";
import { clear, markDone, mute } from "./rows.js";
import * as todo from "./screens/todo.js";
import * as explorer from "./screens/explorer.js";
import * as trends from "./screens/trends.js";
import * as watchlist from "./screens/watchlist.js";
import * as health from "./screens/health.js";
import { palette } from "./quick.js";
import * as visit from "./visit.js";
import * as swipe from "./swipe.js";

const SCREENS = {
  "a-traiter": ["À traiter", "todo", todo], explorer: ["Explorer", "search", explorer], tendances: ["Tendances", "trends", trends],
  watchlist: ["Suivi", "watch", watchlist], sante: ["Santé", "health", health],
};
const app = document.getElementById("app");
let screen = null;
let params = "";
let main = null;
const quick = () => palette(SCREENS, theme, help);

function theme() {
  const root = document.documentElement;
  const dark = root.dataset.theme ? root.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
  root.dataset.theme = dark ? "light" : "dark";
  try { localStorage.setItem("theme", root.dataset.theme); } catch { /* stockage bloqué */ }
}

async function logout() {
  try { await api("POST", "/api/logout", {}); } catch (e) { return toast(e.message); }
  S.session.authenticated = false; forget(); draw();
}

function login() {
  document.querySelectorAll("dialog[open]").forEach((d) => d.close());
  document.getElementById("toasts").replaceChildren();
  clear();
  const msg = h("p", { class: "bad", role: "alert" });
  const input = h("input", { type: "password", id: "password", name: "password", required: true, autocomplete: "current-password" });
  detail.close();
  app.replaceChildren(h("main", { class: "login", id: "contenu" }, h("h1", {}, icon("mark"), h("span", {}, "Vigie"), h("b", {}, "CVE")), h("p", {}, "Connecte-toi pour voir les failles à traiter."),
    h("form", { onsubmit: async (e) => {
      e.preventDefault();
      const button = e.target.querySelector("button"); button.disabled = true; msg.textContent = "";
      try { await api("POST", "/api/login", { password: input.value }); await start(); } catch (x) { msg.textContent = x.message; input.select(); button.disabled = false; }
    } }, h("label", { class: "field" }, "Mot de passe", input), h("button", { class: "primary" }, "Se connecter"), msg)));
  input.focus();
}

function shell() {
  const run = S.view?.health.last_run;
  const late = run && Date.now() - new Date(run) > 36e5;
  const n = S.view?.todo.length;
  main = h("main", { id: "contenu", tabindex: "-1" });
  app.replaceChildren(h("div", { class: "shell" },
    h("nav", { class: "rail", "aria-label": "Écrans" }, h("p", { class: "brand" }, icon("mark"), h("span", {}, "Vigie"), h("b", {}, "CVE")),
      h("button", { id:"quick", class:"quick", onclick:quick, "aria-label":"Recherche rapide", "aria-keyshortcuts":"Control+k Meta+k" },
        icon("search"), h("span", {}, "Recherche"), h("kbd", {}, /Mac/.test(navigator.platform) ? "⌘ K" : "Ctrl K")),
      h("ul", {}, Object.entries(SCREENS).map(([k, [label, ic]]) => h("li", {}, h("a", { id: `nav-${k}`, href: `#/${k}`, "aria-current": k === screen && "page" },
        icon(ic), h("span", {}, label), k === "a-traiter" && n > 0 && h("b", {}, n),
        k === "sante" && S.view?.pending.length > 0 && h("b", {title:"Actions en attente", "aria-label":`${S.view.pending.length} en attente`},S.view.pending.length))))),
      h("div", { class: "railfoot" }, run && h("a", { href: "#/sante", class: `run ${late ? "bad" : ""}` }, icon("clock"), h("span", {}, "Dernier passage", h("br"), age(run))),
        h("button", { id:"help", onclick:help }, icon("keyboard"), h("span", {}, "Raccourcis")),
        h("button", { class: "ghost", id: "theme", onclick: theme }, icon("theme"), h("span", {}, "Thème")),
        S.session.auth_required && h("button", { class: "ghost", id: "logout", onclick: logout }, icon("logout"), h("span", {}, "Déconnexion")))),
    main));
}

// Une actualisation ne doit faire perdre ni la saisie, ni le focus, ni la position
function draw() {
  if (!S.session) return;
  if (!S.session.authenticated) return document.querySelector(".login") ? undefined : login();
  visit.touch();
  const el = document.activeElement;
  const inApp = app.contains(el) && el.id;
  const caret = inApp && el.selectionStart != null && el.type !== "number" ? [el.selectionStart, el.selectionEnd] : null;
  const typed = inApp && el.tagName === "INPUT" && el.type !== "checkbox" ? el.value : null;
  const draft = document.getElementById("add-product")?.value;
  const threshold = document.getElementById("threshold");
  const dirty = threshold && threshold.value !== threshold.dataset.original ? threshold.value : null;
  const opened = [...app.querySelectorAll("details[open]")].map((e) => e.id);
  const positions = [...app.querySelectorAll("#product-map, .scroll[id]")].map((e) => [e.id,e.scrollTop,e.scrollLeft]);
  const y = scrollY;
  shell();
  if (!S.view) {
    main.append(S.error ? h("div", { class: "empty" }, h("h1", {}, "Données indisponibles"), h("p", {}, S.error), h("button", { class: "primary", onclick: refresh }, "Réessayer"))
      : h("p", { class: "loading", role: "status" }, "Chargement des failles…"));
    return;
  }
  if (S.stale) main.append(h("p", { class: "notice", role: "status" }, `Données de ${age(S.view.health.last_run)} : actualisation impossible. ${S.error}`));
  if (!S.view.canAct) {
    clear();
    main.append(h("p", { class: "notice" }, "Lecture seule : la file d'actions n'est pas joignable. Tu peux toujours utiliser les boutons dans Telegram."));
  }
  SCREENS[screen][2].render(main, params);
  main.querySelectorAll("button:not([id]), a:not([id]), summary:not([id])").forEach((el,i) => {
    el.id = `${screen}-control-${i}`;
  });
  const next = document.getElementById("threshold");
  if (next) {
    next.dataset.original = next.value;
    if (dirty != null) next.value = dirty;
  }
  if (draft && document.getElementById("add-product")) document.getElementById("add-product").value = draft;
  opened.forEach((id) => document.getElementById(id)?.setAttribute("open",""));
  positions.forEach(([id,top,left]) => document.getElementById(id)?.scrollTo(left,top));
  detail.draw();
  scrollTo(0, y);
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

function route() {
  const [path, query = ""] = location.hash.replace(/^#\/?/, "").split("?");
  const [first, id] = path.split("/");
  if (first === "cve" && /^CVE-\d{4}-\d{4,}$/i.test(id || "")) {
    if (!screen) { screen = "a-traiter"; draw(); }
    if (S.view) detail.open(id.toUpperCase());
    return;
  }
  const from = location.hash;
  const next = Object.hasOwn(SCREENS, first) ? first : "a-traiter";
  const opened = document.querySelector("#panel .sheet") && (document.querySelector("#panel code")?.textContent || "fin");
  const same = next === screen && query === params;
  S.back = Object.hasOwn(SCREENS, first) ? from : "#/a-traiter";
  detail.close();
  if (same && main?.childElementCount) {
    if (opened) (document.getElementById(`row-${opened}`) || document.getElementById("review") || main).focus({preventScroll:true});
    return;
  }
  screen = next; params = query; clear();
  document.title = `${SCREENS[screen][0]} · Vigie CVE`;
  draw(); scrollTo(0, 0);
  if (!opened && main) main.focus({ preventScroll: true });
}

const HELP = [["/", "Rechercher"], ["j / k", "Faille suivante / précédente"], ["Entrée", "Ouvrir la fiche"], ["t", "Marquer traitée (et passer à la suivante en revue)"], ["s", "Mettre en sourdine"], ["Échap", "Fermer la fiche"], ["?", "Cette aide"]];
HELP.unshift(["⌘ / Ctrl + K", "Recherche rapide"]);
function help() {
  ask("Raccourcis clavier", h("dl", { class:"facts" }, HELP.map(([k,t]) => [h("dt",{},h("kbd",{},k)),h("dd",{},t)])), []);
}

addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k" && S.session?.authenticated && !document.querySelector("dialog[open],.sheet")) {
    e.preventDefault(); quick(); return;
  }
  if (e.metaKey || e.ctrlKey || e.altKey || !S.view || !S.session.authenticated || document.querySelector("dialog[open]")) return;
  if (e.key === "Escape" && document.querySelector(".sheet")) { location.hash = S.back || "#/a-traiter"; return; }
  if (e.target.closest("input, select, textarea") && e.target.type !== "checkbox") return;
  const rows = [...document.querySelectorAll("[data-row]")];
  const id = document.querySelector("#panel code")?.textContent || document.activeElement.closest?.("[data-id]")?.dataset.id;
  const at = rows.findIndex((r) => r.closest("[data-id]").contains(document.activeElement));
  if (e.key === "/") {
    e.preventDefault();
    if (screen !== "explorer" || document.querySelector(".sheet")) { location.hash = screen === "explorer" ? S.back : "#/explorer"; setTimeout(() => document.getElementById("search")?.focus(), 50); } else document.getElementById("search").focus();
  } else if (e.key === "j" || e.key === "k") {
    if (detail.step(e.key === "j" ? 1 : -1)) return;
    const target = rows[e.key === "j" ? at + 1 : Math.max(0, at - 1)];
    target?.focus(); target?.scrollIntoView({ block: "nearest" });
  } else if (e.key === "t" && S.view.canAct && S.view.byId.has(id)) { if (!detail.decide("done")) markDone([id]); }
  else if (e.key === "s" && S.view.canAct && S.view.byId.has(id)) { if (!detail.decide("mute")) mute([id], id); }
  else if (e.key === "?") help();
});

document.getElementById("skip").addEventListener("click", (e) => { e.preventDefault(); main?.focus(); });

async function start() {
  try { await loadSession(); } catch (e) {
    app.replaceChildren(h("main", { class: "login" }, h("h1", {}, "Vigie CVE"), h("p", { class: "bad" }, e.message), h("button", { onclick: start }, "Réessayer")));
    return;
  }
  if (!S.session.authenticated) return draw();
  // L'écran demandé est choisi avant le chargement ; une fiche s'ouvre par-dessus une fois les données là
  const [path, query = ""] = location.hash.replace(/^#\/?/, "").split("?");
  if (Object.hasOwn(SCREENS,path)) { screen = path; params = query; S.back = location.hash; } else screen ||= "a-traiter";
  document.title = `${SCREENS[screen][0]} · Vigie CVE`;
  draw();
  await refresh();
  if (path.startsWith("cve/")) route();
}
subscribe(draw);
addEventListener("hashchange", () => { if (S.session?.authenticated) route(); });
const beat = () => { if (S.session?.authenticated && visit.touch()) draw(); };
setInterval(() => { if (!document.hidden && S.session?.authenticated) refresh(); beat(); }, 60000);
document.addEventListener("visibilitychange", beat);
swipe.install(app, document.getElementById("panel"), detail);
document.addEventListener("visibilitychange", () => { if (!document.hidden && S.session?.authenticated) refresh(); });
start();
