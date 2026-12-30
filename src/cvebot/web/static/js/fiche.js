// Contenu de la fiche. L’alerte reste la source de secours si cve.org ne répond pas.
import { day, h, icon, link, name, plural, score } from "./dom.js";
import { daysLeft, DUE } from "./deadline.js";

const initial = text => text.charAt(0).toUpperCase() + text.slice(1);
const localDay = date => day(`${date}T00:00:00`);

function deadline(c, d) {
  const alert = c?.fix?.match(DUE)?.[1];
  const date = d?.kev?.due_date || d?.action?.match(DUE)?.[1] || alert;
  if (!date) return null;
  const n = daysLeft(date);
  const left = n < 0 ? `${plural(-n, "jour")} de retard` : n === 0 ? "Aujourd’hui" :
    n === 1 ? "Demain" : `Dans ${plural(n, "jour")}`;
  return [
    h("span", { class: "cisa" }, icon("clock"), `CISA : ${localDay(date)}`,
      h("strong", { class: n < 0 ? "late" : "" }, left)),
    alert && alert !== date && h("span", { class: "revised" },
      `L’alerte indiquait le ${localDay(alert)}. La fiche indique le ${localDay(date)}. Vérifie la date auprès de la CISA.`),
  ];
}

// Une graduation par point de CVSS. L’EPSS est une probabilité continue sur 30 jours.
function probability(value) {
  if (value > 0 && value < .0001) return "< 0,01 %";
  if (value > .99 && value < 1) return "> 99 %";
  return value.toLocaleString("fr-FR", { style: "percent", maximumFractionDigits: value < .01 ? 2 : 0 });
}

function measure(label, value, level) {
  const cvss = label === "CVSS";
  return h("div", { class: `measure l${level}` },
    h("span", {}, label),
    value == null ? h("span", { class: "unknown" }, "Indisponible") :
      h("strong", {}, cvss ? [score(value), h("small", {}, " / 10")] : probability(value)),
    value != null && h("div", { class: "scale", "aria-hidden": "true" },
      Array.from({ length: cvss ? 10 : 1 }, (_, i) => h("i", { vars: {
        "--fill": `${100 * Math.max(0, Math.min(1, value - i))}%`,
      } }))),
    h("small", {}, cvss ? "Gravité technique" : [h("span", { class: "sr-only" }, "Probabilité d’"), "Exploitation à 30 jours"]));
}

export function overview(c, d, id) {
  // Le nom de l’alerte est aussi la cible de « Je n’ai pas ce produit ».
  const product = c?.label || d?.label || (c ? name(c) : id);
  const impact = d?.impact || c?.impact;
  const kev = c?.kev || d?.exploited;
  const access = d?.access || (c?.remote && "À distance sans compte");
  const due = deadline(c, d);
  const epss = d?.epss ?? c?.epss;
  return [
    h("h2", { id: "cve-title", class: product.length > 55 ? "long" : "", tabindex: "-1" },
      product, (c || d) && h("span", {}, impact ? initial(impact) : "Conséquence non précisée")),
    (c || d) && [
      (kev || due) && h("p", { class: "danger-line" },
        kev && h("strong", { class: "kev" }, "Exploitée"), due,
        d?.kev?.ransomware && h("strong", {}, "Utilisée par des rançongiciels")),
      h("p", { class: "access" },
        access ? h("span", {}, /^à distance/i.test(access) && icon("remote"), initial(access)) : "Accès non précisé",
        d?.exploit_public && h("strong", {}, "Exploit public")),
      h("div", { class: "measures" },
        measure("CVSS", d?.cvss ?? c?.cvss, c?.level || d?.level),
        measure("EPSS", epss, epss >= .1 ? 2 : 0)),
    ],
  ];
}

function instruction(action) {
  const parts = action.match(/^(Mettre à jour vers |Installer une version plus récente que )(.+?)( ou plus récent.*)?$/);
  if (!parts) return action;
  return [parts[1], h("strong", {}, parts[2]), parts[3]];
}

export function remedy(c, d, error, form) {
  const action = (d?.action || c?.fix || "").replace(DUE, "").trim();
  const fixed = d?.fixed_versions?.filter(version => !action.includes(version));
  const when = d?.priority?.split(" — ")[0];
  const status = error ? h("p", { class: "bad", role: "alert" }, `Fiche complète indisponible : ${error}`) :
    !d && h("p", { class: "loading", role: "status" }, "Lecture de la fiche sur cve.org…");
  if (!c && !d) return status;
  return [
    h("section", { class: "do" },
      h("h3", {}, icon("patch"), when ? initial(when) : "À faire"),
      action ? h("p", { class: "instruction" }, instruction(action)) :
        (d || error) && !fixed?.length && h("p", {}, "Aucun correctif indiqué. Consulte l’avis de l’éditeur."),
      fixed?.length > 0 && h("p", { class: "instruction" }, fixed.length > 1 ? "Versions corrigées : " : "Version corrigée : ",
        h("strong", {}, fixed.join(", "))),
      d?.shield && h("p", {}, h("b", {}, "En attendant : "), d.shield),
      status),
    (form || d?.check || d?.versions?.length > 0) && h("section", { class: "installed" },
      (form || d?.check) && h("h3", {}, form ? "Ma version est-elle touchée ?" : "Ta version"),
      d?.check && h("p", {}, "Lire ta version", h("code", {}, d.check)),
      form,
      d?.versions?.length > 0 && h("p", {}, h("b", {}, "Versions touchées : "), d.versions.join(" ; "))),
  ];
}

function fold(id, title, ...body) {
  return h("details", {}, h("summary", { id }, title, icon("chevron")), ...body);
}

export function references(c, d) {
  const fact = (k, v) => v && [h("dt", {}, k), h("dd", {}, v)];
  const desc = d?.description || c?.desc;
  const english = d?.lang === "fr" && d.description_en;
  return h("div", { class: "references" },
    (desc || english) && fold("d-desc", "Description",
      desc && h("p", { class: "desc", lang: d?.description ? d.lang : c.lang }, desc),
      english && fold("english", "Texte original en anglais", h("p", { lang: "en" }, english))),
    (d || c?.ts) && fold("d-tech", "Détails techniques", h("dl", { class: "facts" },
      fact("Produit sur la fiche", c?.label && c.label !== d?.label && d?.label),
      fact("Priorité", d?.priority && initial(d.priority)), fact("Accès", d?.access),
      fact("Exploit public", d && (d.exploit_public ? "oui" : "aucun connu")),
      fact("CWE", d?.cwes?.join(", ")), fact("Vecteur", d?.cvss_vector && h("code", {}, d.cvss_vector)),
      fact("Signalée le", c?.ts && day(c.ts)), fact("Publiée le", d?.published && day(d.published)),
      fact("Modifiée le", d?.modified && day(d.modified)))),
    d?.links?.length > 0 && fold("d-links", `Liens (${d.links.length})`,
      h("ul", { class: "links" }, d.links.map((item, i) => {
        const a = link(item.url, item.label);
        a.id = `d-link-${i}`;
        return h("li", {}, a);
      }))));
}
