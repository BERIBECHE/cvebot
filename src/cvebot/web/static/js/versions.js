import { add, h, plural } from "./dom.js";
import { S, subscribe } from "./store.js";
import { checkVersion } from "./priority.js";
import { markDone } from "./rows.js";

export const versionInput = (id) => h("input", {
  id, name: "version", required: true, maxlength: 60, pattern: "[vV]?\\d+(\\.\\d+){1,6}",
  title: "Des chiffres séparés par des points, par exemple 2.4.1", placeholder: "2.4.1", autocomplete: "off",
});

subscribe(() => {
  if (!S.view?.canAct) document.getElementById("version-dialog")?.close();
});

function choices(dlg, list, result) {
  const { safe, unknown } = result;
  const labels = { safe: "Non touchées", affected: "Encore touchées", unknown: "Impossible à dire" };
  const out = h("div", { class: "checks-result" });
  const submit = h("button", { id: "classify", class: "primary", disabled: true }, "Classer comme traitées");
  const boxes = new Map();
  const chosen = () => [...boxes].flatMap(([key, box]) => box.checked ? result[key] : []);
  function update() {
    const n = chosen().length;
    submit.disabled = !n;
    submit.textContent = n ? `Classer ${plural(n, "faille")}` : "Classer comme traitées";
  }
  for (const [key, title] of Object.entries(labels)) {
    const ids = result[key];
    const heading = h("strong", {}, `${title} (${ids.length})`);
    const selectable = ids.length > 0 && key !== "affected";
    const section = h("section", { class: `check-group ${key}` },
      ids.length ? h("details", {}, h("summary", { id: `list-${key}` }, heading),
        h("ul", {}, ids.map(id => h("li", {}, h("code", {}, id))))) : heading,
      key === "affected" && ids.length > 0 && h("p", {}, "Ces failles restent à traiter."),
      key === "unknown" && ids.length > 0 && h("p", {}, "Les données de l’éditeur ne suffisent pas. Vérifie son avis avant de classer ces failles."));
    if (selectable) {
      const box = h("input", { id: `choose-${key}`, type: "checkbox", onchange: update });
      boxes.set(key, box);
      add(section, h("label", { class: "check" }, box,
        key === "safe" ? "Classer les failles non touchées" : "Classer malgré l’incertitude"));
    }
    out.append(section);
  }
  const alert = h("p", { class: "bad", role: "alert" });
  if (boxes.size) add(out, submit, alert);
  submit.onclick = async () => {
    const selected = chosen();
    const active = new Set(S.view.todo.filter(c => list.some(x => x.id === c.id && x.label === c.label)).map(c => c.id));
    if (!selected.every(id => active.has(id))) {
      alert.textContent = "La liste a changé. Ferme cette fenêtre et vérifie à nouveau les failles restantes.";
      return;
    }
    const uncertain = boxes.get("unknown")?.checked ? unknown.length : 0;
    const corrected = boxes.get("safe")?.checked ? safe.length : 0;
    const summary = [corrected && plural(corrected, "faille non touchée", "failles non touchées"),
      uncertain && `${plural(uncertain, "faille")} sans confirmation`].filter(Boolean).join(" et ");
    if (await markDone(selected, `Tu vas retirer de la liste à traiter : ${summary}.`)) dlg.close();
  };
  return out;
}

// Hors de #app : le navigateur garde le champ, la sélection et les résultats au rafraîchissement.
export function verifyUpdate({ product, list }, origin) {
  const input = versionInput("installed");
  const status = h("p", { role: "status" });
  const results = h("div", {});
  let request = 0;
  function reset() {
    request++;
    status.textContent = "";
    results.replaceChildren();
  }
  async function verify(e) {
    e.preventDefault();
    reset();
    const token = request;
    const version = input.value.trim();
    status.textContent = "Vérification…";
    try {
      const result = await checkVersion(list, version, (n, total) => {
        if (token === request) status.textContent = `Vérification : ${n} sur ${total}…`;
      });
      if (token !== request || !dlg.open) return;
      const { safe, affected, unknown } = result;
      status.textContent = `Version ${version}`;
      add(status, h("span", { class: "sr-only" },
        ` : ${safe.length} non touchées, ${affected.length} encore touchées, ${unknown.length} impossibles à vérifier.`));
      results.append(choices(dlg, list, result));
    } catch (x) {
      if (token === request) status.textContent = x.message;
    }
  }
  const dlg = h("dialog", { id: "version-dialog", "aria-labelledby": "version-title",
    onclose: () => {
      reset();
      dlg.remove();
      (document.getElementById(origin) || document.getElementById("now-title"))?.focus();
    } },
    h("h2", { id: "version-title" }, product),
    h("p", {}, `Vérifie ${plural(list.length, "faille")}. Ta version n’est pas enregistrée.`),
    h("form", { class: "inline", oninput: reset, onsubmit: verify },
      h("label", { class: "field" }, "Version installée", input),
      h("button", { id: "check-installed", class: "primary" }, "Vérifier")),
    status, results, h("button", { id: "close-check", class: "ghost", onclick: () => dlg.close() }, "Fermer"));
  document.body.append(dlg);
  dlg.showModal();
}
