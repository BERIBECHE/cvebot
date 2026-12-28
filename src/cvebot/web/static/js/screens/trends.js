// Tendances, calculées dans le navigateur à partir des CVE enregistrées par le bot
import { add, h, s, day, plural } from "../dom.js";
import { S } from "../store.js";

let range = 30;
let noMs = false; // un Patch Tuesday (plus de 2 000 failles) écrase tout le reste
const KEYS = [[1, "Moyenne"], [2, "Haute"], [3, "Critique"]];
const start = (d) => new Date(d.getFullYear(), d.getMonth(), d.getDate());

function buckets(cves, days) {
  const step = days > 31 ? 7 : 1;
  const n = Math.ceil(days / step);
  const today = start(new Date());
  const out = Array.from({ length: n }, (_, i) => {
    const from = new Date(today); from.setDate(from.getDate() - (n - i) * step + 1);
    const to = new Date(from); to.setDate(to.getDate() + step);
    return { from, to, 1: 0, 2: 0, 3: 0 };
  });
  for (const c of cves) {
    const d = new Date(c.ts);
    const b = out.find((x) => d >= x.from && d < x.to);
    if (b) b[c.level]++;
  }
  return { list: out, step };
}

const short = (d) => d.toLocaleDateString("fr-FR", { day: "numeric", month: "short" });

function chart({ list, step }) {
  const W = 800, H = 260, L = 68, B = 28, T = 10;
  const top = Math.max(...list.map((b) => b[1] + b[2] + b[3]), 1);
  const unit = 10 ** Math.floor(Math.log10(top));
  const tick = [0.25, 0.5, 1, 2, 2.5].map((m) => m * unit).find((t) => t * 4 >= top && Number.isInteger(t)) || Math.ceil(top / 4);
  const max = tick * 4;
  const y = (v) => T + (H - T - B) * (1 - v / max);
  const bw = (W - L) / list.length;
  const every = Math.ceil(list.length / 7);
  const read = h("p", { class: "readout", "aria-hidden": "true" }, "Survole ou parcours une barre pour lire son détail.");
  const label = (b) => `${step > 1 ? "Semaine du " : ""}${short(b.from)} : ${b[3]} critiques, ${b[2]} hautes, ${b[1]} moyennes`;
  const bars = list.map((b, i) => {
    let acc = 0;
    const show = () => { read.textContent = label(b); };
    return s("g", { class: "bar", tabindex: "0", role: "img", "aria-label": label(b), onmouseenter: show, onfocus: show },
      s("rect", { x: L + i * bw, y: T, width: bw, height: H - T - B, class: "hit" }),
      KEYS.map(([k]) => { const v = b[k]; acc += v; return v > 0 && s("rect", { class: `l${k}`, x: L + i * bw + bw * 0.14, width: bw * 0.72, y: y(acc), height: y(acc - v) - y(acc) }); }),
      i % every === 0 && s("text", { x: L + i * bw + bw / 2, y: H - 8, "text-anchor": "middle" }, short(b.from)));
  });
  return h("figure", {}, s("svg", { viewBox: `0 0 ${W} ${H}`, class: "chart", role: "group", "aria-label": "Failles par période, empilées par gravité" },
    [0, 1, 2, 3, 4].map((i) => [s("line", { x1: L, x2: W, y1: y(i * tick), y2: y(i * tick) }), s("text", { x: L - 8, y: y(i * tick) + 4, "text-anchor": "end" }, i * tick)]), bars), read,
  h("p", { class: "legend" }, [...KEYS].reverse().map(([k, t]) => h("span", { class: `sev l${k}` }, t))),
  h("details", {}, h("summary", {}, "Voir les chiffres"), h("div", { class: "scroll" }, h("table", {},
    h("thead", {}, h("tr", {}, [step > 1 ? "Semaine du" : "Jour", "Critiques", "Hautes", "Moyennes"].map((t) => h("th", { scope: "col" }, t)))),
    h("tbody", {}, [...list].reverse().map((b) => h("tr", {}, h("th", { scope: "row" }, short(b.from)), [3, 2, 1].map((k) => h("td", {}, b[k])))))))));
}

function ranking(title, counts, href) {
  const rows = [...counts].sort((a, b) => b[1] - a[1]).slice(0, 10);
  const max = rows[0]?.[1] || 1;
  return h("section", { class: "ranking" }, h("h2", {}, title), rows.length ? h("ol", {}, rows.map(([k, n]) =>
    h("li", {}, href ? h("a", { href: href(k) }, k) : h("span", {}, k), h("b", {}, n.toLocaleString("fr-FR")), h("i", { vars: { "--w": `${(100 * n) / max}%` } })))) : h("p", { class: "empty" }, "Rien sur cette période."));
}

export function render(root) {
  const all = S.view.cves.filter((c) => c.ts && !(noMs && c.products.some((p) => p.startsWith("Microsoft"))));
  const first = all.reduce((m, c) => (c.ts < m ? c.ts : m), new Date().toISOString());
  const known = Math.max(1, Math.ceil((start(new Date()) - start(new Date(first))) / 864e5) + 1);
  const days = Math.min(range, known);
  const b = buckets(all, days);
  const cves = all.filter((c) => new Date(c.ts) >= b.list[0].from);
  const count = (fn) => { const m = new Map(); cves.forEach((c) => fn(c).forEach((k) => k && m.set(k, (m.get(k) || 0) + 1))); return m; };
  const alerted = new Set(S.view.history.filter((x) => new Date(x.ts) >= b.list[0].from).map((x) => x.id));
  const seen = [...alerted].map((id) => S.view.byId.get(id)).filter(Boolean);
  add(root,
    h("header", { class: "phead" }, h("h1", {}, "Tendances"),
      h("p", { class: "lead" }, `${plural(cves.length, "faille enregistrée", "failles enregistrées")} sur ${plural(days, "jour")}. `,
        known < range && `Le bot a commencé le ${day(first)}. `, "Chaque faille compte une fois, à la date de son dernier signalement."),
      h("div", { class: "seg", role: "group", "aria-label": "Période" }, [7, 30, 90, 120].map((d) =>
        h("button", { id: `r-${d}`, "aria-pressed": String(d === range), onclick: () => { range = d; S.redraw(); } }, `${d} jours`))),
      h("label", { class: "check" }, h("input", { type: "checkbox", id: "no-ms", checked: noMs, onchange: (e) => { noMs = e.target.checked; S.redraw(); } }), "Sans Microsoft")),
    chart(b),
    h("div", { class: "cols" },
      ranking("Produits les plus touchés", count((c) => c.products), (k) => `#/explorer?${new URLSearchParams({ prod: k })}`),
      ranking("Types de faille", count((c) => [c.impact]))),
    h("section", {}, h("h2", {}, "Suivi"), h("p", {}, `${plural(seen.filter((c) => c.handled_at).length, "faille traitée", "failles traitées")} sur les ${seen.length} envoyées en alerte pendant cette période (l'historique des alertes remonte à 21 jours).`)));
}
