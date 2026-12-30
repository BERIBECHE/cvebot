import { day, h, icon, percent, plural } from "./dom.js";
import { S } from "./store.js";
import { DUE, byDeadline } from "./deadline.js";
import { review } from "./detail.js";
import { excludeButton } from "./exclude.js";
import { verifyUpdate } from "./versions.js";
import { GENERIC } from "./rows.js";

// Conserver la portée du correctif : une version citée ne règle pas forcément tout le lot.
function fixFor(list) {
  const counts = new Map();
  for (const c of list) {
    const fix = c.fix.replace(DUE, "").trim();
    if (fix && !GENERIC.test(fix)) counts.set(fix, (counts.get(fix) || 0) + 1);
  }
  if (!counts.size) return null;
  const [fix, n] = [...counts].sort((a, b) => b[1] - a[1])[0];
  return h("p", { class: "task-fix" }, icon("patch"),
    h("span", {}, fix, n < list.length && ` (${plural(n, "faille")} sur ${list.length})`));
}

function task(t, i) {
  const { key, list, product, kev, crit, due, left, remote, epss } = t;
  const id = `task-${encodeURIComponent(key)}`;
  const details = `${id}-view`;
  const update = `${id}-update`;
  const show = () => review([...byDeadline(list.filter(c => c.kev)), ...list.filter(c => !c.kev)], details);
  const focusNext = () => {
    const buttons = document.querySelectorAll(".task-view");
    (document.getElementById(details) || buttons[i] || buttons[buttons.length - 1] || document.getElementById("now-title"))?.focus();
  };
  return h("li", { class: "task" },
    h("span", { class: "rank", "aria-hidden": "true" }, i + 1),
    h("div", { class: "task-info" },
      h("h3", { id }, product),
      h("p", { class: "reasons" },
        kev > 0 ? h("strong", { class: "kev" }, plural(kev, "exploitée")) :
          crit > 0 && h("strong", {}, plural(crit, "critique")),
        due && h("span", { class: "due" }, icon("clock"), h("span", { class: "sr-only" }, "Échéance "),
          `CISA : ${day(`${due}T00:00:00`)}`,
          left < 0 && h("strong", {}, `${plural(-left, "jour")} de retard`),
          left === 0 && h("strong", {}, "aujourd’hui")),
        remote && h("span", {}, icon("remote"), "À distance sans compte"),
        epss >= 0.1 && h("span", { class: "epss", title: "Probabilité d’exploitation dans les 30 jours" },
          h("span", { class: "sr-only" }, "Probabilité d’exploitation dans les 30 jours, "),
          `EPSS ${list.length > 1 ? "max " : ""}: ${percent(epss)}`)),
      fixFor(list)),
    h("button", { id: details, class: "task-view", onclick: show, "aria-haspopup": "dialog",
      "aria-label": `Voir ${plural(list.length, "faille")} de ${product}` },
      `Voir ${plural(list.length, "faille")}`, icon("chevron")),
    S.view.canAct && h("div", { class: "task-actions", role: "group", "aria-labelledby": id },
      h("button", { id: update, class: "primary", "aria-haspopup": "dialog", "aria-label": `J'ai mis à jour ${product}`,
        onclick: () => verifyUpdate(t, update) }, icon("check"), "J'ai mis à jour"),
      excludeButton(list[0], `${id}-exclude`, focusNext)));
}

export function priorities(now, count) {
  return h("section", { class: "priorities", "aria-labelledby": "now-title" },
    h("h2", { id: "now-title", tabindex: "-1" }, "À faire maintenant",
      count > 0 && h("span", {}, plural(count, "faille"))),
    count ? [
      h("p", { class: "hint" }, "Installe les correctifs de l’éditeur dans cet ordre. Si aucun n’existe, cesse d’utiliser le logiciel."),
      h("ol", { class: "tasks", role: "list" }, now.map(task)),
    ] : h("p", { class: "hint" }, "Aucune tâche urgente."));
}
