// Tendances, calculées dans le navigateur à partir des CVE enregistrées par le bot
import { add, h, s, day, plural } from "../dom.js";
import { S } from "../store.js";

let range = 30;
let choice;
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
const total = b => b[1] + b[2] + b[3];
function explorer(b,product) {
  const p = new URLSearchParams({from:+b.from,until:+b.to});
  if (noMs) p.set("noms","1");
  if (product) p.set("prod",product);
  return `#/explorer?${p}`;
}

function chart({ list, step }) {
  const compact = matchMedia("(max-width:760px)").matches;
  const W = compact ? 410 : 900, H = compact ? 240 : 270, L = compact ? 50 : 64, B = 30, T = 24;
  // Un ou deux jours hors norme (Patch Tuesday) ne doivent pas écraser les autres : leur barre est coupée et chiffrée
  const sizes = list.map(total).sort((a, b) => b - a);
  const cut = [1, 0].find((i) => sizes[i + 1] > 0 && sizes[i] > 3 * sizes[i + 1]);
  const top = cut === undefined ? Math.max(sizes[0], 1) : sizes[cut + 1];
  const unit = 10 ** Math.floor(Math.log10(top));
  const tick = [0.25, 0.5, 1, 2, 2.5].map((m) => m * unit).find((t) => t * 4 >= top && Number.isInteger(t)) || Math.ceil(top / 4);
  const max = tick * 4;
  const y = (v) => T + (H - T - B) * (1 - Math.min(v, max) / max);
  const broken = list.filter((b) => total(b) > max);
  const bw = (W - L) / list.length;
  const every = Math.ceil(list.length / (compact ? 4 : 8));
  const read = h("p", { class: "readout", role:"status" });
  const label = (b) => `${plural(b[3],"critique")}, ${plural(b[2],"haute")}, ${plural(b[1],"moyenne")}`;
  const select = h("select",{id:"bucket", "aria-label":"Date du signalement", onchange:e => show(+e.target.value)},
    list.map((b,i) => h("option", {value:String(i)}, `${step>1 ? "Semaine du " : ""}${short(b.from)}`)));
  const link = h("a", {id:"bucket-link"});
  const show = (i,remember=true) => {
    const b=list[i];
    if (remember) choice=+b.from;
    select.value=String(i);
    read.textContent = label(b);
    link.textContent = total(b) ? `Voir ${plural(total(b),"faille")}` : "Aucune faille";
    if (total(b)) link.href=explorer(b); else link.removeAttribute("href");
    bars.forEach((g,k)=>{
      g.classList.toggle("chosen",i===k);
      g.setAttribute("tabindex",i===k ? "0" : "-1");
    });
  };
  const bars = list.map((b, i) => {
    let acc = 0;
    return s("g", { class: "bar", id:`bar-${i}`, tabindex: "-1", role: "button", "aria-label": `${short(b.from)} : ${label(b)}`,
      onfocus:()=>show(i), onclick:()=>show(i), onkeydown:e=>{
        if(["Enter"," "].includes(e.key)){e.preventDefault();show(i);if(total(b))link.click();}
        if(["ArrowLeft","ArrowRight"].includes(e.key)){e.preventDefault();bars[i+(e.key==="ArrowLeft"?-1:1)]?.focus();}
      } },
      s("title",{},`${short(b.from)} : ${label(b)}`),
      s("rect", { x: L + i * bw, y: T, width: bw, height: H - T - B, class: "hit" }),
      KEYS.map(([k]) => { const v = b[k]; acc += v; return v > 0 && acc - v < max && s("rect", { class: `l${k}`, x: L + i * bw + bw * 0.14, width: bw * 0.72, y: y(acc), height: y(acc - v) - y(acc) }); }),
      total(b) > max && [
        s("path", { class: "cut", d: `M${L + i * bw} ${T + 26} l${bw / 4} -7 l${bw / 4} 7 l${bw / 4} -7 l${bw / 4} 7` }),
        s("text", { class: "over", x: Math.min(W - 24, L + i * bw + bw / 2), y: T - 8, "text-anchor": "middle" }, total(b).toLocaleString("fr-FR"))],
      i % every === 0 && s("text", { x: Math.min(W-29,L + i * bw + bw / 2), y: H - 8, "text-anchor": "middle" }, short(b.from)));
  });
  const latest = list.findLastIndex(b => total(b)>0);
  const selected = list.findIndex(b=>+b.from===choice);
  show(selected>=0 ? selected : latest === -1 ? list.length-1 : latest,false);
  return h("figure", {}, h("h2", {}, step > 1 ? "Signalements par semaine" : "Signalements par jour"),
  h("p", { class: "legend" }, [...KEYS].reverse().map(([k, t]) => h("span", { class: `sev l${k}` }, t))),
  s("svg", { viewBox: `0 0 ${W} ${H}`, class: "chart", role: "group", "aria-label": "Failles par période, empilées par gravité" },
    [0, 1, 2, 3, 4].map((i) => [s("line", { x1: L, x2: W, y1: y(i * tick), y2: y(i * tick) }), s("text", { x: L - 8, y: y(i * tick) + 4, "text-anchor": "end" }, i * tick)]), bars),
  broken.length > 0 && h("p", { class: "hint cutnote" }, `${broken.length > 1 ? "Barres coupées" : "Barre coupée"} pour garder les autres lisibles : ${broken.map((b) => `${step > 1 ? "semaine du" : "le"} ${short(b.from)}, ${total(b).toLocaleString("fr-FR")} failles`).join(" ; ")}.`),
  h("div", {class:"bucket"}, select, read, link),
  h("details", {id:"trend-table"}, h("summary", {id:"trend-summary"}, "Voir les chiffres"), h("div", { class: "scroll",id:"trend-scroll" }, h("table", {},
    h("thead", {}, h("tr", {}, [step > 1 ? "Semaine du" : "Jour", "Critiques", "Hautes", "Moyennes"].map((t) => h("th", { scope: "col" }, t)))),
    h("tbody", {}, [...list].reverse().map((b) => h("tr", {}, h("th", { scope: "row" }, short(b.from)), [3, 2, 1].map((k) => h("td", {}, b[k])))))))));
}

function ranking(title, counts, href) {
  const rows = [...counts].sort((a, b) => b[1] - a[1]).slice(0, 10);
  const max = rows[0]?.[1] || 1;
  return h("section", { class: "ranking" }, h("h2", {}, title), rows.length ? h("ol", {}, rows.map(([k, n]) =>
    h("li", {}, href ? h("a", { href: href(k) }, k) : h("span", {}, k), h("b", {}, n.toLocaleString("fr-FR")), h("i", { vars: { "--w": `${(100 * n) / max}%` } })))) : h("p", { class: "empty" }, "Rien sur cette période."));
}

// Avancement : pour chaque semaine d'arrivée, ce qui est traité et ce qui reste
function progression(mine, extra) {
  const today = start(new Date());
  const monday = new Date(today); monday.setDate(monday.getDate() - ((monday.getDay() + 6) % 7));
  const weeks = [0, 1, 2, 3, 4].map((i) => {
    const from = new Date(monday); from.setDate(from.getDate() - 7 * i);
    const to = new Date(from); to.setDate(to.getDate() + 7);
    const list = mine.filter((c) => new Date(c.ts) >= from && new Date(c.ts) < to);
    return { i, from, to, n: list.length, done: list.filter((c) => c.handled_at).length };
  });
  while (weeks.length > 1 && !weeks.at(-1).n) weeks.pop();
  const max = Math.max(...weeks.map((w) => w.n), 1);
  const from = new Date(Date.now() - 7 * 864e5);
  const came = mine.filter((c) => new Date(c.ts) >= from).length;
  const treated = mine.filter((c) => c.handled_at && new Date(c.handled_at) >= from).length;
  const href = (w) => `#/explorer?${new URLSearchParams({ from: +w.from, until: +w.to, st: "todo", ...(noMs && { noms: "1" }) })}`;
  return h("section", { class: "progression" }, h("h2", {}, "Ton avancement"),
    h("p", {}, "Ces 7 derniers jours : ", h("strong", {}, plural(came, "faille arrivée", "failles arrivées")), " à traiter, ", h("strong", {}, plural(treated, "traitée")), ". ",
      came > treated ? "Il en arrive plus que tu n'en traites." : treated > came ? "Tu en traites plus qu'il n'en arrive." : ""),
    h("ul", { class: "weeks" }, weeks.map((w) => h("li", {},
      h("span", { class: w.i ? null : "now" }, w.i ? `Semaine du ${short(w.from)}` : "Cette semaine"),
      h("span", { class: "bar-cell", "aria-hidden": "true" }, w.n > 0 && h("span", { class: "track", vars: { "--w": `${(100 * w.n) / max}%`, "--done": `${(100 * w.done) / w.n}%` } }, h("i"))),
      h("span", {}, w.n ? `${plural(w.done, "traitée")} sur ${w.n}` : "Aucune arrivée",
        w.n > w.done && h("a", { id: `week-${w.i}`, href: href(w), "aria-label": `Voir les failles restantes, ${w.i ? `semaine du ${short(w.from)}` : "cette semaine"} (${w.n - w.done})` }, w.n - w.done > 1 ? `Voir les ${w.n - w.done}` : "Voir"))))),
    h("p", { class: "hint" }, "Failles hautes et critiques de tes produits, à la date de leur dernier signalement. Celles en sourdine ne sont pas comptées."), extra);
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
  const seen = [...alerted].map((id) => S.view.byId.get(id)).filter(c=>c && !(noMs && c.products.some(k=>k.startsWith("Microsoft"))));
  const since = start(new Date()); since.setDate(since.getDate()-14);
  const delta = all.filter(c=>new Date(c.ts)>=since && c.level===3);
  const week = start(new Date()); week.setDate(week.getDate()-7);
  const previous = delta.filter(c=>new Date(c.ts)<week).length;
  const recent = delta.filter(c=>new Date(c.ts)>=week && new Date(c.ts)<start(new Date())).length;
  add(root,
    h("header", { class: "phead" }, h("h1", {}, "Tendances"),
      h("p", { class: "lead" }, `${plural(cves.length, "faille enregistrée", "failles enregistrées")} sur ${plural(days, "jour")}. `,
        known < range && `Le bot a commencé le ${day(first)}. `, "Chaque faille compte une fois, à la date de son dernier signalement."),
      known>=15 && days>=14 && h("p",{class:"comparison"}, h("strong",{},plural(recent,"faille critique","failles critiques")), ` sur les 7 derniers jours complets, contre ${previous} les 7 jours précédents.`),
      h("div", { class: "seg", role: "group", "aria-label": "Période" }, [7, 30, 90, 120].map((d) =>
        h("button", { id: `r-${d}`, "aria-pressed": String(d === range), onclick: () => { choice=undefined; range = d; S.redraw(); } }, `${d} jours`))),
      h("label", { class: "check" }, h("input", { type: "checkbox", id: "no-ms", checked: noMs, onchange: (e) => { noMs = e.target.checked; S.redraw(); } }), "Sans Microsoft")),
    chart(b),
    progression([...new Set([...S.view.todo, ...S.view.cves.filter((c) => c.handled_at && c.level > 1 && !S.view.isMuted(c))])].filter((c) => c.ts && !(noMs && c.products.some((k) => k.startsWith("Microsoft")))),
      h("p", { class: "hint" }, `Alertes : ${plural(seen.filter((c) => c.handled_at).length, "faille traitée", "failles traitées")} sur les ${seen.length} envoyées pendant la période choisie (l'historique des alertes remonte à 21 jours).`)),
    h("div", { class: "cols" },
      ranking("Produits les plus touchés", count((c) => c.products), (k) => explorer({from:b.list[0].from,to:b.list.at(-1).to},k)),
      ranking("Types de faille", count((c) => [c.impact]))));
}
