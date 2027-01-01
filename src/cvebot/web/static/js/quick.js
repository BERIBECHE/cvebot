// Recherche locale. Le texte saisi ne quitte pas la palette.
import { h, icon, plain, name, plural } from "./dom.js";
import { S } from "./store.js";
import { review } from "./detail.js";
import { BUCKETS } from "./deadline.js";

export function palette(screens, theme, help) {
  if (!S.session?.authenticated || !S.view || document.querySelector("dialog[open], body.with-panel")) return;
  const search = h("input", { type:"search", autocomplete:"off", placeholder:"Produit, CVE ou commande…",
    role:"combobox", "aria-label":"Recherche rapide", "aria-expanded":"true", "aria-autocomplete":"list", "aria-controls":"answers" });
  const answers = h("ul", { id:"answers", role:"listbox", "aria-label":"Résultats" });
  const status = h("p", { class:"palette-tips", role:"status" });
  const dlg = h("dialog", { class:"palette", "aria-label":"Recherche rapide", onclose:() => dlg.remove() },
    h("div", { class:"palette-input" }, icon("search"), search,
      h("button", { class:"glyph", "aria-label":"Fermer", onclick:()=>dlg.close() }, icon("close"))),
    answers, status);
  const go = path => () => { location.hash = `#/${path}`; };
  const exploited = S.view.todo.filter(c => c.kev);
  const late = S.view.todo.filter(BUCKETS.late[1]);
  const actions = [
    ...(exploited.length ? [["Revue des failles exploitées", "play", () => review(S.view.todo.filter(c => c.kev)), `${exploited.length} fiches`]] : []),
    ...(late.length ? [["Échéances CISA dépassées", "clock", go("a-traiter?due=late"), plural(late.length, "faille")]] : []),
    ["Failles à distance sans compte", "remote", go("a-traiter?rem=1"), "À traiter"],
    ...Object.entries(screens).map(([path,[label,ic]]) => [label,ic,go(path),"Écran"]),
    ["Changer de thème", "theme", theme, "Commande"],
    ["Raccourcis clavier", "keyboard", help, "Aide"],
  ];
  const counts = new Map();
  for (const c of S.view.todo) for (const k of c.products) counts.set(k,(counts.get(k)||0)+1);
  const products = [...new Set([...counts.keys(), ...S.view.cves.flatMap(c => c.products)])]
    .sort((a,b) => (counts.get(b)||0)-(counts.get(a)||0) || a.localeCompare(b))
    .map(k => [k, "map", go(`${counts.has(k) ? "a-traiter" : "explorer"}?${new URLSearchParams({prod:k})}`),
      counts.has(k) ? `${counts.get(k)} à traiter` : "Explorer"]);
  const cves = [...new Set([...S.view.todo, ...S.view.cves])];
  let found = [], index = -1;
  function choose(i) {
    if (!found[i]) return;
    dlg.close();
    found[i][2]();
  }
  function move(i) {
    if (!found.length) return;
    answers.children[index]?.setAttribute("aria-selected","false");
    index = (i+found.length)%found.length;
    const option = answers.children[index];
    search.setAttribute("aria-activedescendant",option.id);
    option.setAttribute("aria-selected","true");
    option.scrollIntoView({block:"nearest"});
  }
  function draw() {
    const q = plain(search.value.trim());
    const words = q.split(/\s+/);
    const matches = text => words.every(w => text.includes(w));
    const direct = /^cve-\d{4}-\d{4,}$/.test(q) && !S.view.byId.has(q.toUpperCase());
    found = q ? [...actions.filter(([label]) => matches(plain(label))), ...products.filter(([k]) => matches(plain(k))).slice(0,5)] : [...actions];
    if (direct) found.unshift([q.toUpperCase(),"out",go(`cve/${q.toUpperCase()}`),"Consulter la fiche"]);
    if (q) for (const c of cves) {
      if (found.length >= 16) break;
      if (!matches(plain(`${c.id} ${name(c)} ${c.products.join(" ")} ${c.impact}`))) continue;
      found.push([name(c), "patch", go(`cve/${c.id}`), c.id, c.impact]);
    }
    index = -1;
    search.removeAttribute("aria-activedescendant");
    answers.replaceChildren(...found.map(([label,,,meta,impact],i) =>
      h("li", { id:`answer-${i}`, class:"suggestion", role:"option", "aria-selected":"false", onclick:()=>choose(i) },
        h("span", { class:"option-label" }, label, impact && h("small", {}, impact)), h("code", {}, meta))));
    status.textContent = found.length ? `${plural(found.length, "résultat")} · ↑ ↓ pour choisir, Entrée pour ouvrir` : "Aucun résultat. Essaie un produit ou un identifiant CVE.";
    move(0);
  }
  search.addEventListener("input",draw);
  search.addEventListener("keydown", e => {
    if (e.isComposing || !["ArrowDown","ArrowUp","Enter"].includes(e.key)) return;
    e.preventDefault();
    if (e.key === "Enter") choose(index);
    else move(index + (e.key === "ArrowUp" ? -1 : 1));
  });
  document.body.append(dlg);
  dlg.showModal();
  draw();
}
