import { add, h, age, day, link, plural, toast, score } from "../dom.js";
import { S, cancel } from "../store.js";

const TYPES = { done: "Traité", undo: "Rouvrir", mute: "Sourdine", unmute: "Lever la sourdine", watch: "Suivre", unwatch: "Ne plus suivre", threshold: "Seuil d'alerte" };

function describe(a) {
  const what = a.type === "threshold" ? (a.value == null ? "valeur par défaut" : score(a.value)) : a.targets.length > 3 ? plural(a.targets.length, "élément") : a.targets.join(", ");
  return `${TYPES[a.type]} : ${what}${a.type === "mute" ? `, ${a.value} jours` : ""}`;
}

export function render(root) {
  const { health: H, digest_queue: queue, pending, canAct } = S.view;
  const late = !H.last_run || Date.now() - new Date(H.last_run) > 36e5;
  const st = H.last_run_stats || {};
  const fact = (k, v) => [h("dt", {}, k), h("dd", {}, v)];
  add(root,
    h("header", { class: "phead" }, h("h1", {}, "Santé du bot"),
      h("p", { class: `lead ${late || H.errors.length ? "bad" : ""}` }, late ? `Le bot n'a pas tourné depuis plus d'une heure (dernier passage ${age(H.last_run)}). Vérifie les GitHub Actions.`
        : H.errors.length ? `${plural(H.errors.length, "source")} en panne. Le bot réessaie à chaque passage.` : `Tout fonctionne. Dernier passage ${age(H.last_run)}.`)),
    H.errors.length > 0 && h("section", {}, h("h2", {}, "Sources en panne"), h("ul", { class: "plist" }, H.errors.map((e) => h("li", {}, h("span", {}, e.source), h("span", { class: "meta" }, `depuis ${age(e.since).replace("il y a ", "")}`))))),
    h("section", {class:"collection"}, h("h2", {}, "Collecte"), h("dl", { class: "facts" },
      fact("cve.org", age(H.last_cveorg_check)), fact("NVD", age(H.last_nvd_check)), fact("Dernier digest", H.last_digest ? day(H.last_digest) : "aucun"),
      fact("Dernier passage", `${(st.nvd || 0) + (st.cveorg || 0)} fiches lues, ${plural(st.alerts || 0, "alerte")}`),
      fact("Failles exploitées connues (CISA)", H.kev_known.toLocaleString("fr-FR")), fact("Traductions en cache", H.translations.toLocaleString("fr-FR")))),
    h("section", {class:"pending"}, h("h2", {}, "Actions en attente"),
      !canAct ? h("p", { class: "empty" }, "La file d'actions n'est pas joignable : l'interface est en lecture seule. Vérifie le dépôt cvebot-actions et son jeton.")
        : !pending.length ? h("p", { class: "empty" }, "Aucune. Tes clics apparaissent ici jusqu'au prochain passage du bot.")
          : h("ul", { class: "plist" }, pending.map((a) => h("li", {}, h("span", {}, describe(a)), h("span", { class: "meta" }, age(a.created_at)),
            h("div", { class: "rowacts" }, h("button", { id:`cancel-${a.id}`, disabled: a.temp, onclick: async () => {
              try { toast((await cancel(a)) ? "Action annulée." : "Trop tard : le bot l'a déjà prise en compte."); } catch (e) { toast(`Annulation impossible : ${e.message}`); }
            } }, "Annuler")))))),
    h("section", {class:"digest"}, h("h2", {}, "Prochain récapitulatif"), h("p", {}, queue.length ? `${plural(queue.length, "élément")} en attente pour le récapitulatif du matin.` : "Rien en attente."),
      queue.length > 0 && h("ul", { class: "plist" }, queue.map((q) => h("li", {}, /^CVE-/.test(q.id || "") ? h("a", { href: `#/cve/${q.id}` }, q.title || q.id) : q.link ? link(q.link, q.title) : h("span", {}, q.title),
        h("span", { class: "meta" }, q.type === "certfr" ? "CERT-FR" : q.type === "vendor" ? "Avis éditeur" : `CVSS ${score(q.cvss)}`))))));
}
