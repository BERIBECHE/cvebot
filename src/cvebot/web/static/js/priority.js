// « À faire maintenant » : quoi traiter en premier, et pourquoi. Aucun affichage ici.
import { name } from "./dom.js";
import { dueOf, daysLeft } from "./deadline.js";
import { S, act, api, labelKey } from "./store.js";

export const NOW_MAX = 5;

const best = (list, fn) => Math.max(0, ...list.map(fn));

// Un logiciel = une tâche. Seules comptent les failles qui pressent ; les autres suivent la même mise à jour.
function task(key, list) {
  const kev = list.filter((c) => c.kev);
  const dates = kev.map(dueOf).filter(Boolean).sort();
  const left = dates.length ? daysLeft(dates[0]) : null;
  const remote = (kev.length ? kev : list.filter((c) => c.level === 3)).some((c) => c.remote);
  const epss = best(list, (c) => c.epss || 0);
  const crit = list.filter((c) => c.level === 3).length;
  return {
    key, product: name(list[0]), list, kev: kev.length, crit, due: dates[0] || null, left, remote, epss, cvss: best(list, (c) => c.cvss || 0),
    urgent: kev.length > 0 || (crit > 0 && remote) || epss >= 0.1,
    // Exploitée, à distance, très probable : le danger réel passe avant le retard. Puis l'échéance, puis la gravité.
    rank: [kev.length ? 1 : 0, remote ? 1 : 0, epss >= 0.1 ? 1 : 0, left == null ? 0 : left < 0 ? 2 : left < 8 ? 1 : 0, epss, crit, best(list, (c) => c.cvss || 0)],
  };
}

const compare = (a, b) => {
  for (let i = 0; i < a.rank.length; i++) if (a.rank[i] !== b.rank[i]) return b.rank[i] - a.rank[i];
  return a.product.localeCompare(b.product);
};

// { now: 5 tâches au plus, later: les autres tâches } ; chaque faille est dans une tâche et une seule
export function plan(todo) {
  const map = new Map();
  for (const c of todo) {
    const key = labelKey(name(c));
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(c);
  }
  const tasks = [...map].map(([key, list]) => task(key, list)).sort(compare);
  const now = tasks.filter((t) => t.urgent).slice(0, NOW_MAX);
  return { now, later: tasks.filter((t) => !now.includes(t)) };
}

// Ce que « Je n'ai pas ce produit » ferait : écarter ce logiciel, ou arrêter le suivi s'il porte le nom d'un produit suivi.
// null : nom trop large ou inconnu, ne pas proposer le bouton.
const RESERVED = ["microsoft", "fortinet", "cisco", "produit non identifié"];
export function dismissal(c) {
  const key = labelKey(c.label || "");
  if (!key || RESERVED.includes(key)) return null;
  const product = S.view.watchlist.products.find((p) => labelKey(p.name) === key);
  return product ? { type: "unwatch", target: product.name } : { type: "absent", target: c.label };
}
export const dismiss = ({ type, target }) =>
  act(type, [target], null, type === "unwatch" ? `${target} n'est plus suivi` : `${target} écarté`);

// Compare une version installée à toutes les failles d'une tâche. Rien n'est enregistré.
// progress(faites, total) est appelé après chaque lot. Renvoie { safe, affected, unknown } : des listes d'ID.
export async function checkVersion(list, version, progress = () => {}) {
  const out = { safe: [], affected: [], unknown: [] };
  const ids = list.map((c) => c.id);
  for (let i = 0; i < ids.length; i += 40) {
    const { data } = await api("POST", "/api/check-versions", { cves: ids.slice(i, i + 40), version, product: name(list[0]) });
    for (const r of data.results) out[r.status].push(r.cve);
    progress(Math.min(i + 40, ids.length), ids.length);
  }
  return out;
}
