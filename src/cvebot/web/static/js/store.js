// État du bot + actions en attente superposées. L'état confirmé (S.raw) n'est jamais modifié ici.
import { toast, plural } from "./dom.js";

export const S = { session: null, raw: null, view: null, stale: false, error: null };
const listeners = new Set();
export const subscribe = (fn) => listeners.add(fn);
const notify = () => listeners.forEach((fn) => fn());

let etag = null;
let local = []; // actions envoyées d'ici, le temps que l'API les renvoie

export class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

export async function api(method, path, body, headers = {}) {
  let res;
  try {
    res = await fetch(path, {
      method, credentials: "same-origin",
      headers: method === "GET" ? headers : { "Content-Type": "application/json", "X-CVEBot": "1" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch { throw new ApiError(0, "Connexion impossible. Vérifie ton réseau."); }
  if (res.status === 304) return { status: 304 };
  const data = await res.json().catch(() => null);
  if (!res.ok) {
    if (res.status === 401 && path !== "/api/login" && S.session) { S.session.authenticated = false; notify(); }
    throw new ApiError(res.status, data?.error?.message || "Le serveur n'a pas répondu correctement.");
  }
  return { status: res.status, data, etag: res.headers.get("ETag") };
}

export async function loadSession() {
  S.session = (await api("GET", "/api/session")).data;
}

export async function refresh() {
  let changed;
  try {
    const r = await api("GET", "/api/state", undefined, etag && S.raw ? { "If-None-Match": etag } : {});
    changed = r.status !== 304 || S.stale || S.error;
    if (r.status !== 304) {
      S.raw = r.data; etag = r.etag;
      const known = new Set(S.raw.pending_actions.map((a) => a.id));
      local = local.filter((a) => a.temp || (!known.has(a.id) && Date.now() - a.at < 30000));
    }
    S.stale = false; S.error = null;
  } catch (e) {
    if (e.status === 401) return;
    S.stale = Boolean(S.raw); S.error = e.message;
    return notify();
  }
  if (changed) rebuild();
}

export function forget() { S.raw = S.view = etag = null; local = []; }

export const labelKey = (t) => t.trim().replace(/\s+/g, " ").toLowerCase();
const active = (until) => Boolean(until) && new Date(until) > new Date();

function rebuild() {
  const raw = S.raw;
  const pending = [...raw.pending_actions, ...local];
  const over = new Map();
  const mutes = new Map(raw.mutes.map((m) => [m.key.toLowerCase(), { ...m }]));
  let products = raw.watchlist.products.map((p) => ({ ...p }));
  let removed = [...raw.watchlist.removed];
  let threshold = raw.watchlist.threshold_override;
  const absent = new Map((raw.absent || []).map((a) => [labelKey(a.label), { ...a }]));
  const set = (id, patch) => over.set(id, { ...over.get(id), ...patch, pending: true });
  for (const a of pending) {
    const until = a.type === "mute" ? new Date(+new Date(a.created_at) + a.value * 864e5).toISOString() : null;
    for (const t of a.targets) {
      const low = t.toLowerCase();
      if (a.type === "done") set(t, { handled_at: a.created_at });
      else if (a.type === "undo") set(t, { handled_at: null });
      else if (a.type === "mute" || a.type === "unmute") {
        if (until) mutes.set(low, { key: t, until, pending: true }); else mutes.delete(low);
        if (/^cve-/i.test(t)) set(t, { muted_until: until });
        const p = products.find((x) => x.name.toLowerCase() === low);
        if (p) Object.assign(p, { muted_until: until, pending: true });
      } else if (a.type === "watch") {
        removed = removed.filter((x) => x.toLowerCase() !== low);
        if (!products.some((x) => x.name.toLowerCase() === low)) products.push({ name: t, category: "En attente du bot", origin: "added", muted_until: null, count_30d: 0, pending: true });
      } else if (a.type === "unwatch") {
        products = products.filter((x) => x.name.toLowerCase() !== low);
        removed.push(t);
      } else if (a.type === "absent") absent.set(labelKey(t), { label: t, since: a.created_at, pending: true });
      else if (a.type === "present") absent.delete(labelKey(t));
    }
    if (a.type === "threshold") threshold = a.value;
  }
  const cves = raw.cves.map((c) => (over.has(c.id) ? { ...c, ...over.get(c.id) } : c));
  const byId = new Map(cves.map((c) => [c.id, c]));
  const mutedKey = (k) => active(mutes.get(k.toLowerCase())?.until);
  const isMuted = (c) => active(c.muted_until) || (c.products.length > 0 && c.products.every(mutedKey))
    || (c.label.toLowerCase().includes("microsoft") && mutedKey("microsoft"));
  const isAbsent = (c) => absent.has(labelKey(c.label));
  // Un produit retiré du suivi emporte ses failles, sans attendre le passage du bot
  const gone = new Set(pending.filter((a) => a.type === "unwatch").flatMap((a) => a.targets));
  const unfollowed = (c) => c.products.length > 0 && c.products.every((k) => gone.has(k) && !products.some((p) => p.name === k));
  S.view = {
    ...raw, cves, byId, isMuted, isAbsent, pending, absent: [...absent.values()],
    todo: raw.todo.map((id) => byId.get(id)).filter((c) => c && !c.handled_at && !isMuted(c) && !isAbsent(c) && !unfollowed(c)),
    mutes: [...mutes.values()].filter((m) => active(m.until)),
    watchlist: { ...raw.watchlist, products, removed: [...new Set(removed)], threshold_override: threshold },
    canAct: raw.capabilities.actions,
  };
  notify();
}

const INVERSE = { done: "undo", undo: "done", mute: "unmute", watch: "unwatch", unwatch: "watch", absent: "present", present: "absent" };

async function post(type, targets, value) {
  const entry = { id: `tmp-${crypto.randomUUID()}`, type, targets, value, created_at: new Date().toISOString(), at: Date.now(), temp: true };
  local.push(entry); rebuild();
  try {
    const { data } = await api("POST", "/api/actions", { type, targets, value });
    Object.assign(entry, data.action, { temp: false, at: Date.now() });
    return entry;
  } catch (e) {
    local = local.filter((a) => a !== entry); rebuild();
    // Réponse perdue : l'action est peut-être partie quand même, la file fait foi
    if (!e.status || e.status >= 500) {
      etag = null; refresh();
      throw new Error(`${e.message} Regarde « Actions en attente » dans Santé avant de recommencer.`);
    }
    throw e;
  }
}

// Envoie une action (par lots de 100) et propose de l'annuler
export async function act(type, targets, value, message, inverse) {
  if (!S.view?.canAct) return toast("Les actions sont indisponibles : l'interface est en lecture seule.");
  const batches = targets.length ? [] : [[]];
  for (let i = 0; i < targets.length; i += 100) batches.push(targets.slice(i, i + 100));
  const sent = [];
  try {
    for (const b of batches) sent.push(await post(type, b, value));
    rebuild();
    toast(`${message}. En attente du bot, 2 à 3 min en général.`, () => undo(sent, inverse));
  } catch (e) {
    toast(sent.length ? `${sent.length} lot(s) sur ${batches.length} envoyés, puis échec : ${e.message}` : `Action non envoyée : ${e.message}`,
      sent.length ? () => undo(sent, inverse) : undefined);
  }
}

export async function cancel(a) {
  try {
    await api("DELETE", `/api/actions/${a.id}`);
  } catch (e) {
    if (e.status !== 404) throw e;
    return false;
  }
  local = local.filter((x) => x.id !== a.id);
  S.raw.pending_actions = S.raw.pending_actions.filter((x) => x.id !== a.id);
  etag = null;
  rebuild();
  return true;
}

async function undo(sent, inverse) {
  try {
    let late = 0;
    for (const a of sent) {
      if (await cancel(a)) continue;
      const [type, value] = inverse || [INVERSE[a.type], null];
      if (!type) throw new Error("le bot l'a déjà appliquée, refais le réglage à la main");
      await post(type, a.targets, value); late++;
    }
    rebuild();
    toast(late ? "Le bot l'avait déjà appliquée : l'action inverse est envoyée." : "Action annulée.");
  } catch (e) { toast(`Annulation impossible : ${e.message}`); }
}

export const countLabel = (ids) => plural(ids.length, "faille");
