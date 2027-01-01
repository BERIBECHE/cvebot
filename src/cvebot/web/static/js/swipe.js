// Gestes tactiles : ligne vers la droite = traité, vers la gauche = sourdine ; fiche = suivante ou précédente.
// Chaque geste double un bouton visible. Le défilement vertical reste au navigateur (touch-action: pan-y).
import { h } from "./dom.js";
import { S } from "./store.js";
import { markDone, mute } from "./rows.js";

const KEY = "gestes";
const COMMIT = 96;
let known = false;
try { known = localStorage.getItem(KEY) === "vu"; } catch { /* stockage bloqué */ }
function learned() {
  known = true;
  try { localStorage.setItem(KEY, "vu"); } catch { /* stockage bloqué */ }
}

export function gestureHint() {
  if (known || !S.view.canAct || !matchMedia("(pointer:coarse)").matches) return null;
  return h("p", { class: "gesture" }, h("span", {}, "Glisse une faille vers la droite pour la marquer traitée, vers la gauche pour la mettre en sourdine."),
    h("button", { id: "gesture-ok", class: "plain", onclick: (e) => { learned(); e.target.closest(".gesture").remove(); } }, "Compris"));
}

// Suit un doigt à l'horizontale ; les 24 px du bord sont laissés au retour du navigateur
function track(root, pick, move, end) {
  let el = null, x = 0, y = 0, dx = 0, on = false;
  const stop = (commit) => { if (el) { const target = el; el = null; if (on) end(target, commit ? dx : 0); } on = false; };
  root.addEventListener("pointerdown", (e) => {
    dx = 0;
    if (e.pointerType !== "touch" || !e.isPrimary || e.clientX < 24 || e.clientX > innerWidth - 24) return;
    el = pick(e.target); x = e.clientX; y = e.clientY; on = false;
  });
  root.addEventListener("pointermove", (e) => {
    if (!el || !e.isPrimary) return;
    dx = e.clientX - x;
    if (!on) {
      if (Math.abs(e.clientY - y) > 14 && Math.abs(e.clientY - y) > Math.abs(dx)) { el = null; return; }
      if (Math.abs(dx) < 14) return;
      on = true;
    }
    move(el, dx);
  });
  root.addEventListener("pointerup", () => stop(true));
  root.addEventListener("pointercancel", () => stop(false));
  // Un glissement ne doit pas ouvrir la fiche ni cocher la case sous le doigt
  let until = 0;
  root.addEventListener("pointerup", () => { if (Math.abs(dx) > 14) until = Date.now() + 350; }, true);
  root.addEventListener("click", (e) => { if (Date.now() < until && e.detail) { e.preventDefault(); e.stopPropagation(); } }, true);
}

export function install(app, panel, detail) {
  track(app, (t) => {
    const li = S.view?.canAct && t.closest(".row");
    return li && !S.view.byId.get(li.dataset.id)?.handled_at ? li : null;
  }, (li, dx) => {
    li.classList.add("swiping");
    li.classList.toggle("go", Math.abs(dx) > COMMIT);
    li.dataset.to = dx > 0 ? "Traité" : "Sourdine";
    li.style.setProperty("--dx", `${dx}px`);
  }, (li, dx) => {
    li.classList.remove("swiping", "go");
    li.style.removeProperty("--dx");
    if (Math.abs(dx) <= COMMIT) return;
    learned();
    if (dx > 0) markDone([li.dataset.id]); else mute([li.dataset.id], li.dataset.id);
  });
  track(panel, (t) => (t.closest("input, .ruler, code") ? null : t.closest(".fiche:not(.bilan) .scroll")),
    (sheet, dx) => sheet.style.setProperty("translate", `${dx * 0.35}px`),
    (sheet, dx) => {
      sheet.style.removeProperty("translate");
      if (Math.abs(dx) > 70) detail.step(dx < 0 ? 1 : -1);
    });
}
