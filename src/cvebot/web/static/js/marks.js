// Logo et repères de logiciels (maquette A). Un monogramme pour les autres : pas d'icône générique partout.
import { s, h } from "./dom.js";

const vector = (d, size, filled = true, cls = "") => s("svg", {
  viewBox: "0 0 24 24", width: size, height: size, "aria-hidden": "true", class: `mk ${filled ? "filled" : "stroked"} ${cls}`,
}, s("path", { d }));

export const logo = () => vector("M0 4h5l5 10 5-10h4l-8 16H8zm13 16 8-16h3l-8 16Z", 26);
export const stripes = () => vector("M0 19 6 5h4L4 19zm7 0 6-14h4l-6 14zm7 0 6-14h4l-6 14z", 15);

const MARKS = [
  [/windows/i, "M1 1h10.3v10.3H1zM12.7 1H23v10.3H12.7zM1 12.7h10.3V23H1zm11.7 0H23V23H12.7z", 19],
  [/grafana/i, "m9 3 3-3 3 3 4-.5.9 3.5 3.3 2.5-1.7 3.1.5 3.7-2 1.5C17 25 6 26 3 17l-2-1 .9-4L.5 9 4 7l1-4zm10 12c.5-7-8-10-12-5-5 7 4 15 10 9 3-4-2-10-6-6-2 2 0 5 2 4-1-1-1-2 .2-2.6C16 14 16 18 13 19c-6 1-7-8 0-9 3 0 5 2 6 5Z", 22],
  [/vmware/i, "M11 8V5q0-2 2-2h6q2 0 2 2v6q0 2-2 2h-6q-2 0-2-2zm-6 2 5-2q2-1 3 1l2.5 6q.7 2-1 3l-6 2.7q-2 1-3-1l-2.6-6.2q-1-2 2.1-3.5z", 24, false],
  [/glpi/i, "M2 4h20v4H6v8h12v-2h-7v-4h11v10H2z", 21],
  [/forti/i, "M1 8Q1 4 6 4h1v4zm8-4h6v4H9zm8 0h1q5 0 5 4h-6zM1 10h6v4H1zm16 0h6v4h-6zM1 16h6v4H6q-5 0-5-4zm8 0h6v4H9zm8 0h6q0 4-5 4h-1Z", 21],
  [/apache/i, "M2 23 14 7 6 16l2-6 4-5c2-2 7-5 10-4l-1 6-5 3 4-1-2 4-6 2h4l-4 3-5 1-4 5z", 21],
];

export function mark(product) {
  if (/^CVE-/.test(product)) return h("span", { class: "mark" });
  const m = MARKS.find(([re]) => re.test(product));
  const text = /\.net/i.test(product) ? ".NET" : product.replace(/^Microsoft /i, "").split(/[\s_-]+/).filter(Boolean).map((w) => w[0]).join("").slice(0, 2).toUpperCase();
  return h("span", { class: "mark", "aria-hidden": "true" }, m ? vector(m[1], m[2], m[3] !== false) : text);
}
