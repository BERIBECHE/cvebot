// Cadran (maquette C) : les priorités à leur retard sur l'échéance CISA. Un rayon = 21 jours, un anneau = une semaine.
// Les libellés sont de vrais boutons rangés sur deux colonnes : ils ne se chevauchent pas et se lisent sans le dessin.
import { h, s, day, plural } from "./dom.js";
import { pick } from "./split.js";

const late = (n) => (n == null ? "Sans échéance" : n > 0 ? `${plural(n, "jour")} de retard` : n === 0 ? "Aujourd’hui" : `Dans ${plural(-n, "jour")}`);
let observer = null;

export function radar(tasks) {
  const plot = h("div", { class: "plot" });
  const items = tasks.map((t, i) => {
    const n = t.left == null ? null : -t.left;
    const key = `t:${t.key}`;
    const button = h("button", { type: "button", class: `label${n > 0 ? " over" : ""}`, id: `radar-${encodeURIComponent(t.key)}`, "data-entry": key,
      onclick: () => pick(key) },
      h("span", { class: "index" }, i + 1), h("span", { class: "label-text" }, h("span", { class: "label-name" }, t.product),
        h("span", { class: "delay" }, late(n), h("span", { class: "sr-only" }, `, ${plural(t.list.length, "faille")}`))));
    return { t, i, n, key, button };
  });
  const list = h("ol", { class: "labels", "aria-label": "Priorités et retard sur l'échéance CISA" }, items.map((x) => h("li", {}, x.button)));
  observer?.disconnect();
  observer = new ResizeObserver(() => { if (plot.isConnected) chart(plot, items); });
  observer.observe(plot);
  return h("div", { class: "radar" }, h("div", { class: "stage" }, plot, list),
    h("p", { class: "muted small radar-note" }, `Bord : aujourd’hui, ${day(new Date().toISOString())}. Chaque anneau vers le centre : une semaine de retard ; au cœur, 21 jours ou plus. Les numéros donnent l’ordre de traitement.`));
}

function chart(plot, items) {
  const w = plot.clientWidth, height = plot.clientHeight;
  if (!w || !height) return;
  const stage = plot.parentElement;
  const columns = stage.clientWidth >= 560;
  const cx = w / 2, cy = height / 2;
  const r = Math.max(60, Math.min(w / 2 - (columns ? 168 : 30), height / 2 - 30));
  const point = (angle, radius) => [cx + Math.cos(angle * Math.PI / 180) * radius, cy + Math.sin(angle * Math.PI / 180) * radius];
  const circle = ([x, y], rad, cls) => s("circle", { cx: x, cy: y, r: rad, class: cls });
  const line = ([x1, y1], [x2, y2], cls) => s("line", { x1, y1, x2, y2, class: cls });
  const radius = (n) => r * (1 - .84 * Math.min(21, Math.max(0, n)) / 21);
  const paper = s("svg", { width: w, height, class: "paper", "aria-hidden": "true" });
  for (let i = 0; i < 24; i++) paper.append(line(point(i * 15, r * .16), point(i * 15, r), i % 6 ? "spoke" : "axis"));
  for (let n = 0; n <= 21; n++) if (n % 7 === 0 || (r > 150 && n % 7 === 3)) paper.append(circle([cx, cy], radius(n), n % 7 ? "ring" : n ? "week" : "edge"));
  for (let i = 0; i < 120; i++) paper.append(line(point(i * 3, r + 2), point(i * 3, r + (i % 5 ? 5 : 9)), i % 5 ? "tick" : "major"));
  for (const n of [7, 14, 21]) paper.append(s("text", { x: cx, y: cy - radius(n) + 4, class: "axis-text", "text-anchor": "middle" }, `${n} j`));
  paper.append(circle([cx, cy], 3, "origin"));
  const angles = [-40, -142, 28, 148, 82];
  const placed = items.map((x) => {
    const a = angles[x.i % 5];
    const offset = x.n == null ? 0 : Math.min(Math.max(0, x.n), 21);
    return { ...x, a, offset, p: point(a + offset * 1.52, radius(offset)), end: point(a, r), side: Math.cos(a * Math.PI / 180) >= 0 ? 1 : -1 };
  });
  // Deux colonnes : les libellés gardent au moins 46 px entre eux
  for (const side of [1, -1]) {
    const col = placed.filter((x) => x.side === side).sort((a, b) => a.end[1] - b.end[1]);
    let y = 22;
    for (const x of col) { x.y = Math.max(y, Math.min(height - 22, x.end[1])); y = x.y + 46; }
    let max = height - 22;
    for (const x of [...col].reverse()) { x.y = Math.min(x.y, max); max = x.y - 46; }
  }
  stage.classList.toggle("sided", columns);
  for (const x of placed) {
    let d = `M${x.end}`;
    for (let j = .25; j <= x.offset; j += .25) d += ` L${point(x.a + j * 1.52, radius(j))}`;
    const g = s("g", { class: `${x.n > 0 ? "over" : x.n === 0 ? "today" : "future"}`, "data-marker": x.key });
    if (columns) {
      const reach = cx + x.side * (r + 24);
      g.append(s("path", { d: `M${x.end} L${point(x.a, r + 14)} L${[reach, x.y]} h${x.side * 8}`, class: "leader" }));
      x.button.style.top = `${x.y}px`;
      x.button.style.left = x.side > 0 ? `${reach + 12}px` : "";
      x.button.style.right = x.side < 0 ? `${w - reach + 12}px` : "";
      x.button.style.maxWidth = `${Math.max(80, (x.side > 0 ? w - reach : reach) - 16)}px`;
    } else {
      x.button.style.top = x.button.style.left = x.button.style.right = x.button.style.maxWidth = "";
    }
    g.append(s("path", { d, class: "trace" }), circle(x.end, 3, "pin"), circle(x.p, 12, "marker"),
      s("text", { x: x.p[0], y: x.p[1] + 4.5, class: "index", "text-anchor": "middle" }, String(x.i + 1)),
      circle(x.p, 22, "hit"));
    g.addEventListener("click", () => pick(x.key));
    paper.append(g);
  }
  plot.replaceChildren(paper);
}
