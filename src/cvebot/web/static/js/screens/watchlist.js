import { add, h, ask, day, plural, score } from "../dom.js";
import { S, act } from "../store.js";
import { mute } from "../rows.js";

async function remove(p) {
  if (await ask(`Ne plus suivre ${p.name} ?`, h("p", {}, "Tu ne recevras plus aucune alerte pour ce produit, même critique. Tu pourras le remettre depuis cette page."), [["Ne plus suivre", true, "danger"]]))
    act("unwatch", [p.name], null, `${p.name} n'est plus suivi`);
}

function item(p, can) {
  return h("li", {}, h("a", { href: `#/explorer?${new URLSearchParams({ prod: p.name })}` }, p.name),
    h("span", { class: "meta" }, `${p.count_30d} en 30 j`, p.muted_until && h("span", { class: "state" }, `sourdine jusqu'au ${day(p.muted_until)}`), p.pending && h("span", { class: "state wait" }, "en attente du bot")),
    can && h("div", { class: "rowacts" },
      p.muted_until ? h("button", { onclick: () => act("unmute", [p.name], null, `${p.name} réactivé`, ["mute", 7]) }, "Réactiver")
        : h("button", { class: "ghost", "aria-label": `Mettre ${p.name} en sourdine`, onclick: () => mute([p.name], p.name) }, "Sourdine"),
      h("button", { class: "ghost", "aria-label": `Ne plus suivre ${p.name}`, onclick: () => remove(p) }, "Retirer")));
}

export function render(root) {
  const w = S.view.watchlist;
  const can = S.view.canAct;
  const cats = new Map();
  for (const p of w.products) cats.set(p.category, [...(cats.get(p.category) || []), p]);
  const other = S.view.mutes.filter((m) => !w.products.some((p) => p.name === m.key));
  const current = w.threshold_override ?? w.thresholds.min_cvss_alert;
  add(root,
    h("header", { class: "phead" }, h("h1", {}, "Produits suivis"), h("p", { class: "lead" }, `${plural(w.products.length, "produit suivi", "produits suivis")}. Sélectionne un produit pour voir ses failles.`),
      h("a", {class:"jump",href:"#seuil",onclick:e=>{e.preventDefault();document.getElementById("seuil").focus();}}, `Seuil d’alerte : CVSS ${score(current)}`)),
    can && h("form", { class: "inline", onsubmit: (e) => {
      e.preventDefault();
      const input = e.target.elements.product; const v = input.value.trim();
      if (v.length < 2) return;
      input.value = "";
      act("watch", [v], null, `${v} ajouté`);
    } }, h("label", { class: "field" }, "Suivre un produit ou un éditeur", h("input", { id: "add-product", name: "product", required: true, minlength: 2, maxlength: 60, placeholder: "Par exemple : Nextcloud", autocomplete: "off" })), h("button", { class: "primary" }, "Ajouter")),
    [...cats].sort((a, b) => a[0].localeCompare(b[0])).map(([c, list]) => h("section", {}, h("h2", {}, c), h("ul", { class: "plist" }, list.map((p) => item(p, can))))),
    w.removed.length > 0 && h("section", {}, h("h2", {}, "Produits retirés"), h("ul", { class: "plist" }, w.removed.map((n) =>
      h("li", {}, h("span", {}, n), can && h("div", { class: "rowacts" }, h("button", { onclick: () => act("watch", [n], null, `${n} de nouveau suivi`) }, "Suivre à nouveau")))))),
    other.length > 0 && h("section", {}, h("h2", {}, "Autres sourdines"), h("ul", { class: "plist" }, other.map((m) =>
      h("li", {}, h("span", {}, m.key), h("span", { class: "meta" }, `jusqu'au ${day(m.until)}`), can && h("div", { class: "rowacts" }, h("button", { onclick: () => act("unmute", [m.key], null, "Sourdine levée", ["mute", 7]) }, "Réactiver")))))),
    h("section", {id:"seuil",tabindex:"-1"}, h("h2", {}, "Seuil d'alerte"),
      h("p", {}, `Alerte immédiate à partir d'un CVSS de ${score(current)}. En dessous, la faille attend le digest du matin.`),
      can && h("form", { class: "inline", onsubmit: (e) => {
        e.preventDefault();
        const v = Number(e.target.elements.th.value);
        e.target.elements.th.dataset.original = e.target.elements.th.value;
        act("threshold", [], v, `Seuil réglé sur ${score(v)}`, ["threshold", S.raw.watchlist.threshold_override]);
      } }, h("label", { class: "field" }, "CVSS minimum (0 à 10)", h("input", { id: "threshold", name: "th", type: "number", min: 0, max: 10, step: 0.1, value: current, required: true })), h("button", {}, "Enregistrer"),
      w.threshold_override != null && h("button", { type: "button", class: "ghost", onclick: () => act("threshold", [], null, "Seuil par défaut rétabli", ["threshold", w.threshold_override]) }, "Valeur par défaut"))));
}
