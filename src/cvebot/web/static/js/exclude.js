import { ask, h, plural, toast } from "./dom.js";
import { S, labelKey } from "./store.js";
import { dismissal, dismiss } from "./priority.js";
import { clear } from "./rows.js";

// Comme dans store.js : un retrait de suivi laisse les autres abonnements actifs.
function impact({ type, target }) {
  const key = labelKey(target);
  const same = (c) => labelKey(c.label) === key;
  if (type === "absent") return { count: S.view.todo.filter(same).length };
  const gone = new Set(S.view.pending.filter(a => a.type === "unwatch").flatMap(a => a.targets));
  for (const p of S.view.watchlist.products) gone.delete(p.name);
  gone.add(target);
  const leaves = (c) => c.products.length > 0 && c.products.every(k => gone.has(k));
  return {
    count: S.view.todo.filter(leaves).length,
    remains: S.view.todo.some(c => (same(c) || c.products.includes(target)) && !leaves(c)),
  };
}

export function excludeButton(c, id, after) {
  if (!S.view.canAct || !c || S.view.isAbsent(c)) return null;
  const d = dismissal(c);
  if (!d) return null;
  const { type, target } = d;
  const whole = type === "unwatch";
  const removed = () => S.view.watchlist.removed.some(n => labelKey(n) === labelKey(target));
  if (!whole && removed() && !S.view.todo.some(x => x.id === c.id)) return null;
  // L'API valide contre le suivi confirmé. Pendant un retrait, elle refuserait
  // d'écarter le même nom s'il apparaît encore via une autre source.
  if (!whole && S.raw.watchlist.products.some(p => labelKey(p.name) === labelKey(target))) {
    return h("span", { class: "muted exclude exclude-pending" }, "Retrait en attente du bot");
  }
  const confirm = async () => {
    const { count, remains } = impact(d);
    const ok = await ask(whole ? `Ne plus suivre ${target} ?` : `Écarter ${target} ?`,
      h("div", { class: "exclude-note", id: "exclude-note", tabindex: "-1", autofocus: true },
        whole && h("p", {}, "Tu arrêtes le suivi de tout le produit, pour toutes ses versions."),
        h("p", {}, h("strong", {}, count ? plural(count, "faille") : "Aucune faille"),
          count > 1 ? " sortiront de la liste à traiter." : count ? " sortira de la liste à traiter." : " ne sortira de la liste à traiter."),
        h("p", {}, "Tu ne recevras plus aucune alerte pour ce logiciel, ",
          h("strong", {}, "même si une faille est exploitée"), ", jusqu’à ce que tu le remettes dans Suivi."),
        remains && h("p", {}, "Certaines failles resteront visibles grâce à un autre suivi.")),
      [[whole ? "Arrêter le suivi" : "Écarter ce logiciel", true, "danger"]]);
    if (!S.view?.canAct) return;
    if (!ok) return document.getElementById(id)?.focus({ preventScroll: true });
    const latest = dismissal(c);
    if (latest?.type !== type || latest.target !== target || impact(d).count !== count || S.view.isAbsent(c)) {
      toast("La liste a changé. Vérifie le produit avant de recommencer.");
      return;
    }
    clear();
    await dismiss(d);
    if (!S.view) return;
    if (whole ? removed() : S.view.isAbsent(c)) after?.();
  };
  return h("button", { id, class: "plain exclude", "aria-haspopup": "dialog",
    "aria-label": `Je n'ai pas ce produit : ${target}`, onclick: confirm }, "Je n'ai pas ce produit");
}
