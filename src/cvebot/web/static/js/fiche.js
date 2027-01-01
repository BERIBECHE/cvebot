// Contenu de la fiche. L’alerte reste la source de secours si cve.org ne répond pas.
import { day, h, icon, link, name, plural, score } from "./dom.js";
import { daysLeft, DUE } from "./deadline.js";
import { mark, stripes } from "./marks.js";

const initial = (text) => text.charAt(0).toUpperCase() + text.slice(1);
const localDay = (date) => day(`${date}T00:00:00`);

function probability(value) {
  if (value == null) return "Indisponible";
  if (value > 0 && value < .0001) return "< 0,01 %";
  if (value > .99 && value < 1) return "> 99 %";
  return value.toLocaleString("fr-FR", { style: "percent", maximumFractionDigits: 2 });
}

export const productOf = (c, d, id) => c?.label || d?.label || (c ? name(c) : id);

export function product(c, d, id) {
  const label = productOf(c, d, id);
  return h("div", { class: "product" }, mark(label), h("span", { class: "name" }, label));
}

// Les graduations : du premier signalement à aujourd'hui, en corail au-delà de l'échéance
function timeline(c, d) {
  const alert = c?.fix?.match(DUE)?.[1];
  const due = d?.kev?.due_date || d?.action?.match(DUE)?.[1] || alert;
  if (!due) return null;
  const today = new Date().toLocaleDateString("sv");
  const days = (a, b) => Math.round((Date.parse(a) - Date.parse(b)) / 864e5);
  const left = daysLeft(due);
  const begin = (d?.kev?.date_added || c?.ts || due).slice(0, 10);
  const start = [begin, due, today].sort()[0];
  const end = [today, due].sort().at(-1);
  const length = Math.max(1, days(end, start));
  const position = (x) => Math.max(0, Math.min(100, days(x, start) / length * 100));
  const label = left < 0 ? `${plural(-left, "jour")} de retard` : left === 0 ? "Aujourd’hui" : left === 1 ? "Demain" : `Dans ${plural(left, "jour")}`;
  const count = Math.max(24, Math.min(length * 4, 64));
  const ruler = h("div", { class: "ruler", "aria-hidden": "true" }, Array.from({ length: count + 1 }, (_, i) => {
    const pct = i / count * 100;
    return h("i", { class: `${i % 4 ? "" : "long"} ${left <= 0 && pct >= position(due) ? "alarm" : pct <= position(today) ? "elapsed" : ""}` });
  }), h("b", { class: "cursor", vars: { left: `${position(left < 0 ? due : today)}%` } }));
  const at = position(due);
  return h("section", { class: "timeline" },
    h("div", { class: "heading" }, h("h3", {}, "Échéance CISA"), h("span", { class: left <= 0 ? "alarm" : "" }, label)),
    ruler,
    h("div", { class: "timeline-dates" }, h("span", {}, at > 30 ? localDay(start) : ""),
      h("span", { class: "when", vars: { left: `clamp(48px, ${at}%, calc(100% - 48px))` } }, localDay(due)),
      h("span", {}, at < 70 ? "Aujourd’hui" : "")),
    alert && alert !== due && h("p", { class: "revised" },
      `L’alerte indiquait le ${localDay(alert)}. La fiche indique le ${localDay(due)}. Vérifie la date auprès de la CISA.`));
}

export function summary(c, d, id, title = "h2") {
  if (!c && !d) return h(title, { id: title === "h2" ? null : "cve-title", tabindex: "-1" }, id);
  const impact = d?.impact || c?.impact;
  const kev = c?.kev || d?.exploited;
  const desc = d?.description || c?.desc;
  const access = d?.access || (c?.remote ? "À distance sans compte" : "Accès non précisé");
  const epss = d?.epss ?? c?.epss;
  const cvss = d?.cvss ?? c?.cvss;
  const fact = (k, v, tip) => h("div", { class: "fact" }, h("dt", { title: tip }, k), h("dd", {}, v));
  return [
    h("div", { class: "identifier" },
      h("button", { class: "identifier-copy", id: "copy-id", type: "button", title: "Copier l'identifiant",
        onclick: () => navigator.clipboard?.writeText(id).catch(() => {}) }, h("code", {}, id), icon("copy")),
      kev && h("span", { class: "alarm kev" }, stripes(), "Exploitée"),
      d?.kev?.ransomware && h("span", { class: "alarm" }, "Utilisée par des rançongiciels"),
      d?.exploit_public && h("span", { class: "alarm" }, "Exploit public")),
    h(title, { class: "impact-title", id: "fiche-title", tabindex: "-1" }, impact ? initial(impact) : "Conséquence non précisée"),
    desc && h("p", { class: "description", lang: d?.description ? d.lang : c?.lang }, desc),
    h("dl", { class: "factline" },
      fact("CVSS", cvss == null ? "Indisponible" : `${score(cvss)} / 10`, "Gravité technique, sur 10"),
      fact("EPSS", probability(epss), "Probabilité d’exploitation à 30 jours"),
      fact("Accès", initial(access).replaceAll(" · ", ", "))),
    timeline(c, d),
  ];
}

function instruction(action) {
  const parts = action.match(/^(Mettre à jour vers |Installer une version plus récente que )(.+?)( ou plus récent.*)?$/);
  if (!parts) return action;
  return [parts[1], h("strong", {}, parts[2]), parts[3]];
}

export function correction(c, d, error) {
  const action = (d?.action || c?.fix || "").replace(DUE, "").trim();
  const fixed = d?.fixed_versions?.filter((v) => !action.includes(v));
  const when = d?.priority?.split(" — ")[0];
  const status = error ? h("p", { class: "alarm", role: "alert" }, `Fiche complète indisponible : ${error}`) :
    !d && h("p", { class: "muted", role: "status" }, "Lecture de la fiche sur cve.org…");
  if (!c && !d) return h("section", { class: "correction" }, status);
  const main = d?.links?.find((l) => l.label === "Correctif");
  let go = null;
  if (main) { go = link(main.url, "Correctif"); go.id = "d-fix-link"; }
  return h("section", { class: "correction" },
    h("div", { class: "heading" }, h("h3", {}, "Que faire ?"), go),
    when && h("p", { class: "when-todo" }, initial(when)),
    action ? h("p", { class: "instruction" }, instruction(action)) :
      (d || error) && !fixed?.length && h("p", {}, "Aucun correctif indiqué. Consulte l’avis de l’éditeur."),
    fixed?.length > 0 && h("p", {}, fixed.length > 1 ? "Versions corrigées : " : "Version corrigée : ", h("strong", {}, fixed.join(", "))),
    d?.shield && h("p", { class: "muted" }, "En attendant : ", d.shield),
    status);
}

export function installed(d, form) {
  if (!form && !d?.check) return null;
  return h("section", { class: "verify" },
    h("h3", {}, form ? "Vérifier ma version" : "Ta version"),
    d?.check && h("p", { class: "muted" }, "Lire ta version : ", h("code", {}, d.check)),
    form);
}

const fold = (id, title, ...body) => h("details", {}, h("summary", { id }, icon("right"), title), ...body);

export function references(c, d) {
  const fact = (k, v) => v && [h("dt", {}, k), h("dd", {}, v)];
  const english = d?.lang === "fr" && d.description_en;
  return h("div", { class: "references" },
    d?.versions?.length > 0 && fold("d-versions", "Versions concernées", h("ul", {}, d.versions.map((v) => h("li", {}, v)))),
    english && fold("english", "Texte original en anglais", h("p", { lang: "en" }, english)),
    (d || c?.ts) && fold("d-tech", "Données techniques et sources",
      h("dl", { class: "pairs" },
        fact("Produit sur la fiche", c?.label && c.label !== d?.label && d?.label),
        fact("Priorité", d?.priority && initial(d.priority)), fact("Accès", d?.access),
        fact("Exploit public", d && (d.exploit_public ? "oui" : "aucun connu")),
        fact("CWE", d?.cwes?.join(", ")), fact("Vecteur", d?.cvss_vector && h("code", {}, d.cvss_vector)),
        fact("Signalée le", c?.ts && day(c.ts)), fact("Publiée le", d?.published && day(d.published)),
        fact("Modifiée le", d?.modified && day(d.modified))),
      d?.links?.length > 0 && h("ul", { class: "links" }, d.links.map((x, i) => {
        const a = link(x.url, x.label);
        a.id = `d-link-${i}`;
        return h("li", {}, a);
      }))));
}
