// « Depuis ta dernière visite » : deux repères de date gardés dans ce navigateur, aucune faille n'y est écrite.
// Une visite se termine après 30 minutes sans activité.
import { S } from "./store.js";

const KEY = "visite";
const GAP = 30 * 60000;
let state = {};
try { state = JSON.parse(localStorage.getItem(KEY)) || {}; } catch { /* stockage bloqué ou illisible */ }
if (typeof state !== "object" || Array.isArray(state)) state = {};
const valid = (x) => x && Number.isFinite(x.at) && typeof x.mark === "string";
let base = valid(state.base) ? state.base : null; // ce que tu avais vu à la fin de la visite précédente
let last = valid(state.last) ? state.last : null;
let activity = Date.now();
document.addEventListener("visibilitychange", () => { if (!document.hidden) activity = Date.now(); }, true);
for (const ev of ["pointerdown", "keydown", "wheel", "touchmove"]) addEventListener(ev, () => { activity = Date.now(); }, { passive: true, capture: true });

const save = () => { try { localStorage.setItem(KEY, JSON.stringify({ base, last })); } catch { /* stockage bloqué */ } };
const mark = () => S.view.cves.reduce((m, c) => ((c.ts || "") > m ? c.ts : m), "");

// Appelé avant chaque affichage et chaque minute. Vrai si une nouvelle visite vient de commencer.
export function touch() {
  const now = Date.now();
  if (!S.view || document.hidden || now - activity > GAP) return false;
  const fresh = Boolean(last) && now - last.at > GAP;
  if (fresh) base = last;
  last = { at: now, mark: mark() };
  save();
  return fresh;
}

export function seenAll() { base = { at: Date.now(), mark: mark() }; save(); }
export const since = () => base?.at ?? null;
export const isNew = (c) => Boolean(base && !c.handled_at && c.ts > base.mark);
// Sans visite précédente connue, les nouveautés sont celles des 7 derniers jours
export const isRecent = (c) => (base ? isNew(c) : (c.ts || "") > new Date(Date.now() - 7 * 864e5).toISOString());

export function when() {
  const d = new Date(base.at);
  const hour = d.toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" });
  const days = Math.round((new Date().setHours(0, 0, 0, 0) - new Date(base.at).setHours(0, 0, 0, 0)) / 864e5);
  return days === 0 ? `de ${hour}` : days === 1 ? `d'hier à ${hour}` : `du ${d.toLocaleDateString("fr-FR", { day: "numeric", month: "short" })} à ${hour}`;
}
