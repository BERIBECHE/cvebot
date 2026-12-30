import { add, h, icon, ask, day, plain, plural, score } from "../dom.js";
import { S, act } from "../store.js";
import { mute } from "../rows.js";

// État conservé entre les actualisations automatiques (toutes les 60 s)
let query = "";
let sortMode = "category"; // "category" | "count"
const closedSections = new Set();
let draftThreshold = null;

function hash(str) {
  let v = 2166136261;
  for (let i = 0; i < str.length; i++) v = Math.imul(v ^ str.charCodeAt(i), 16777619);
  return (v >>> 0).toString(36);
}

function keyId(prefix, label) {
  const slug = plain(String(label)).replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 24) || "item";
  return `${prefix}-${slug}-${hash(String(label))}`;
}

function parseThreshold(raw) {
  if (raw === "" || raw == null) return null;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0 || n > 10) return null;
  return n;
}

function recentCves() {
  const since = Date.now() - 30 * 864e5;
  return (S.view.cves || []).filter((c) => {
    if (!c.ts) return false;
    const t = Date.parse(c.ts);
    return Number.isFinite(t) && t >= since;
  });
}

function countAtThreshold(list, th) {
  return list.filter((c) => c.cvss != null && Number.isFinite(Number(c.cvss)) && Number(c.cvss) >= th).length;
}

async function remove(p) {
  if (await ask(`Ne plus suivre ${p.name} ?`, h("p", {}, "Tu ne recevras plus aucune alerte pour ce produit, même critique. Tu pourras le remettre depuis cette page."), [["Ne plus suivre", true, "danger"]]))
    act("unwatch", [p.name], null, `${p.name} n'est plus suivi`);
}

function item(p, can, showCategory = false) {
  const kid = keyId("prod", p.name);
  return h("li", {},
    h("a", { id: `${kid}-link`, href: `#/explorer?${new URLSearchParams({ prod: p.name })}` }, p.name),
    h("span", { class: "meta" },
      `${p.count_30d} en 30 j`,
      showCategory && h("span", { class: "cat-tag" }, p.category),
      p.muted_until && h("span", { class: "state" }, `sourdine jusqu'au ${day(p.muted_until)}`),
      p.pending && h("span", { class: "state wait" }, "en attente du bot")),
    can && h("div", { class: "rowacts" },
      p.muted_until
        ? h("button", { id: `${kid}-unmute`, onclick: () => act("unmute", [p.name], null, `${p.name} réactivé`, ["mute", 7]) }, "Réactiver")
        : h("button", { id: `${kid}-mute`, class: "ghost", "aria-label": `Mettre ${p.name} en sourdine`, onclick: () => mute([p.name], p.name) }, "Sourdine"),
      h("button", { id: `${kid}-remove`, class: "ghost", "aria-label": `Ne plus suivre ${p.name}`, onclick: () => remove(p) }, "Retirer")));
}

function collapsible(sectionKey, domId, title, count, content, forceOpen = false) {
  const isOpen = forceOpen || !closedSections.has(sectionKey);
  const dlg = h("details", {
    id: domId,
    class: "suivi-group",
    open: isOpen,
    ontoggle: (e) => {
      if (forceOpen) return;
      if (e.target.open) closedSections.delete(sectionKey);
      else closedSections.add(sectionKey);
    },
  },
  h("summary", { id: `${domId}-summary`, class: "suivi-summary" },
    icon("chevron"),
    h("span", {}, title),
    count != null && h("b", {}, count.toLocaleString("fr-FR"))),
  content);
  return dlg;
}

function filterProducts(products, rawQuery) {
  const words = plain(rawQuery.trim()).split(/\s+/).filter(Boolean);
  if (!words.length) return [...products];
  return products.filter((p) => {
    const hay = plain(`${p.name} ${p.category}`);
    return words.every((w) => hay.includes(w));
  });
}

function renderThresholdPreview(box, recent, current, selected, can, rangeEl) {
  const currentCount = countAtThreshold(recent, current);
  const withoutCvss = recent.filter((c) => c.cvss == null || !Number.isFinite(Number(c.cvss))).length;
  const noteParts = [
    `Comptage des CVE enregistrées ces 30 derniers jours par score CVSS${withoutCvss > 0 ? ` (${plural(withoutCvss, "sans score", "sans score")} non ${withoutCvss > 1 ? "comptées" : "comptée"})` : ""}.`,
    "Les CVE exploitées envoient une alerte quel que soit leur score.",
  ];
  if (can) noteParts.push("Rien n'est enregistré avant de cliquer sur « Enregistrer ».");

  if (rangeEl && selected != null) {
    rangeEl.setAttribute("aria-valuetext", `CVSS ${score(selected)}`);
  }

  box.replaceChildren();
  if (!can) {
    add(box,
      h("div", { class: "th-stats single" },
        h("div", { class: "th-stat" },
          h("span", { class: "th-stat-label" }, `Seuil actuel (CVSS ${score(current)})`),
          h("strong", { class: "th-stat-value" }, currentCount.toLocaleString("fr-FR")),
          h("span", { class: "th-stat-sub" }, "CVE enregistrées sur 30 j"))),
      h("p", { class: "th-note" }, noteParts.join(" ")));
    return;
  }

  if (selected == null) {
    add(box,
      h("div", { class: "th-stats" },
        h("div", { class: "th-stat is-chosen" },
          h("span", { class: "th-stat-label" }, "Seuil choisi"),
          h("strong", { class: "th-stat-value" }, "–"),
          h("span", { class: "th-stat-sub" }, "Entre un nombre entre 0 et 10")),
        h("div", { class: "th-stat" },
          h("span", { class: "th-stat-label" }, `Seuil actuel (CVSS ${score(current)})`),
          h("strong", { class: "th-stat-value" }, currentCount.toLocaleString("fr-FR")),
          h("span", { class: "th-stat-sub" }, "CVE enregistrées sur 30 j"))),
      h("p", { class: "th-note" }, noteParts.join(" ")));
    return;
  }

  const chosenCount = countAtThreshold(recent, selected);
  const changed = selected !== current;
  const diff = chosenCount - currentCount;
  const deltaText = !changed
    ? "Réglage identique au seuil actuel."
    : diff === 0
      ? "Même nombre de CVE qu'au seuil actuel."
      : diff > 0
        ? `${diff.toLocaleString("fr-FR")} CVE de plus qu'au seuil actuel.`
        : `${(-diff).toLocaleString("fr-FR")} CVE de moins qu'au seuil actuel.`;

  add(box,
    h("div", { class: "th-stats" },
      h("div", { class: `th-stat is-chosen${changed ? " is-changed" : ""}` },
        h("span", { class: "th-stat-label" }, `Seuil choisi (CVSS ${score(selected)})`),
        h("strong", { class: "th-stat-value" }, chosenCount.toLocaleString("fr-FR")),
        h("span", { class: "th-stat-sub" }, "CVE enregistrées sur 30 j")),
      h("div", { class: "th-stat" },
        h("span", { class: "th-stat-label" }, `Seuil actuel (CVSS ${score(current)})`),
        h("strong", { class: "th-stat-value" }, currentCount.toLocaleString("fr-FR")),
        h("span", { class: "th-stat-sub" }, "CVE enregistrées sur 30 j"))),
    h("p", { class: "th-delta" }, deltaText),
    changed && h("p", { class: "th-unsaved" }, "Pas encore enregistré. Clique sur « Enregistrer » pour appliquer ce seuil."),
    h("p", { class: "th-note" }, noteParts.join(" ")));
}

export function render(root) {
  const w = S.view.watchlist;
  const can = S.view.canAct;
  const other = S.view.mutes.filter((m) => !w.products.some((p) => p.name === m.key));
  const current = w.threshold_override ?? w.thresholds.min_cvss_alert;
  const recent = recentCves();
  const initialSelected = draftThreshold != null ? parseThreshold(draftThreshold) : current;

  const listBox = h("div", { id: "products-list", class: "products-list" });
  const countBox = h("p", { id: "filter-count", role: "status", "aria-live": "polite" });
  const clearBtn = h("button", {
    id: "clear-filter-product",
    type: "button",
    class: "ghost",
    hidden: !query.length,
    "aria-label": "Effacer la recherche",
    onclick: () => {
      query = "";
      const input = document.getElementById("filter-product");
      if (input) {
        input.value = "";
        input.focus();
      }
      updateList();
    },
  }, "Effacer");

  const updateList = () => {
    const total = w.products.length;
    const trimmed = query.trim();
    const isFiltering = trimmed.length > 0;
    const matched = filterProducts(w.products, query);
    clearBtn.hidden = !query.length;

    if (!isFiltering) {
      countBox.textContent = plural(matched.length, "produit affiché", "produits affichés");
    } else {
      countBox.textContent = `${plural(matched.length, "produit affiché", "produits affichés")} sur ${total.toLocaleString("fr-FR")}`;
    }

    listBox.replaceChildren();

    if (total === 0) {
      add(listBox, h("div", { class: "suivi-empty" },
        h("p", {}, "Tu ne suis encore aucun produit. Ajoute un produit ou un éditeur ci-dessus pour recevoir ses alertes.")));
      return;
    }

    if (matched.length === 0) {
      add(listBox, h("div", { class: "suivi-empty" },
        h("p", {}, `Aucun produit ne correspond à « ${trimmed} ».`),
        can && h("p", { class: "hint" }, "Tu peux mettre ce texte dans le champ d'ajout pour commencer à le suivre."),
        h("div", { class: "suivi-empty-actions" },
          can && h("button", {
            id: "use-search-to-add",
            type: "button",
            class: "primary",
            onclick: () => {
              const addInput = document.getElementById("add-product");
              if (!addInput) return;
              addInput.value = trimmed.slice(0, 60);
              addInput.scrollIntoView({ block: "nearest" });
              addInput.focus();
            },
          }, `Ajouter « ${trimmed} »`),
          h("button", {
            id: "reset-filter-product",
            type: "button",
            class: "ghost",
            onclick: () => {
              query = "";
              const input = document.getElementById("filter-product");
              if (input) {
                input.value = "";
                input.focus();
              }
              updateList();
            },
          }, "Effacer la recherche"))));
      return;
    }

    if (sortMode === "count") {
      const sorted = [...matched].sort((a, b) => (b.count_30d || 0) - (a.count_30d || 0) || a.name.localeCompare(b.name, "fr"));
      add(listBox, h("ul", { class: "plist" }, sorted.map((p) => item(p, can, true))));
      return;
    }

    const cats = new Map();
    for (const p of matched) cats.set(p.category, [...(cats.get(p.category) || []), p]);
    const sortedCats = [...cats].filter(([, list]) => list.length > 0).sort((a, b) => a[0].localeCompare(b[0], "fr"));
    add(listBox, sortedCats.map(([c, list]) =>
      collapsible(
        `cat:${c}`,
        keyId("cat-section", c),
        c,
        list.length,
        h("ul", { class: "plist" }, list.map((p) => item(p, can, false))),
        isFiltering,
      )));
  };

  const previewBox = h("div", { id: "threshold-preview", class: "th-preview", role: "status", "aria-live": "polite" });
  const rangeInput = can ? h("input", {
    id: "threshold-range",
    class: "th-range",
    type: "range",
    min: 0,
    max: 10,
    step: 0.1,
    value: initialSelected ?? current,
    "aria-describedby": "threshold-preview",
    oninput: (e) => {
      const raw = e.target.value;
      const thInput = document.getElementById("threshold");
      if (thInput) {
        thInput.value = raw;
        draftThreshold = thInput.value === thInput.dataset.original ? null : raw;
      } else {
        draftThreshold = raw;
      }
      renderThresholdPreview(previewBox, recent, current, parseThreshold(raw), can, rangeInput);
    },
  }) : null;

  const thNumber = can ? h("input", {
    id: "threshold",
    name: "th",
    type: "number",
    min: 0,
    max: 10,
    step: 0.1,
    value: current,
    required: true,
    "aria-describedby": "threshold-preview",
    oninput: (e) => {
      const raw = e.target.value;
      draftThreshold = raw === e.target.dataset.original ? null : raw;
      const val = parseThreshold(raw);
      if (val != null && rangeInput) rangeInput.value = val;
      renderThresholdPreview(previewBox, recent, current, val, can, rangeInput);
    },
  }) : null;

  add(root,
    h("header", { class: "phead" },
      h("h1", {}, "Produits suivis"),
      h("p", { class: "lead" }, `${plural(w.products.length, "produit suivi", "produits suivis")}. Sélectionne un produit pour voir ses failles.`),
      h("a", {
        id: "jump-seuil",
        class: "jump",
        href: "#seuil",
        onclick: (e) => {
          e.preventDefault();
          document.getElementById("seuil").focus();
        },
      }, `Seuil d’alerte : CVSS ${score(current)}`)),
    can && h("form", {
      class: "inline",
      onsubmit: (e) => {
        e.preventDefault();
        const input = e.target.elements.product;
        const v = input.value.trim();
        if (v.length < 2) return;
        input.value = "";
        act("watch", [v], null, `${v} ajouté`);
      },
    },
    h("label", { class: "field" }, "Suivre un produit ou un éditeur",
      h("input", { id: "add-product", name: "product", required: true, minlength: 2, maxlength: 60, placeholder: "Par exemple : Nextcloud", autocomplete: "off" })),
    h("button", { id: "add-product-submit", class: "primary" }, "Ajouter")),
    S.view.absent.length > 0 && h("section", { class: "suivi-secondary" },
      collapsible("absent", "absent-section", "Logiciels écartés", S.view.absent.length,
        h("ul", { class: "plist" }, S.view.absent.map(({ label, since, pending }) =>
          h("li", {},
            h("span", {}, label),
            h("span", { class: "meta" }, since && `depuis le ${day(since)}`,
              pending && h("span", { class: "state wait" }, "en attente du bot")),
            can && h("div", { class: "rowacts" },
              h("button", { id: keyId("present", label), "aria-label": `Remettre ${label}`,
                onclick: () => {
                  act("present", [label], null, `${label} de nouveau pris en compte`);
                  (document.getElementById("absent-section-summary") || document.getElementById("filter-product"))?.focus();
                } }, "Remettre"))))))),
    h("div", { class: "suivi-tools", role: "search", "aria-label": "Filtrer et trier mes produits" },
      h("div", { class: "suivi-tools-row" },
        h("div", { class: "field" },
          h("label", { for: "filter-product" }, "Chercher dans mes produits"),
          h("div", { class: "search-input-wrap" },
            h("input", {
              id: "filter-product",
              type: "search",
              value: query,
              placeholder: "Nom ou catégorie…",
              autocomplete: "off",
              oninput: (e) => {
                query = e.target.value;
                updateList();
              },
            }),
            clearBtn)),
        h("label", { class: "field", for: "sort-product" }, "Trier par",
          h("select", {
            id: "sort-product",
            onchange: (e) => {
              sortMode = e.target.value === "count" ? "count" : "category";
              updateList();
            },
          },
          h("option", { value: "category", selected: sortMode === "category" }, "Par catégorie"),
          h("option", { value: "count", selected: sortMode === "count" }, "Par nombre de failles (30 j)")))),
      h("div", { class: "suivi-status" }, countBox)),
    listBox,
    w.removed.length > 0 && h("section", { class: "suivi-secondary" },
      collapsible("removed", "removed-section", "Produits retirés", w.removed.length,
        h("ul", { class: "plist" }, w.removed.map((n) => {
          const rid = keyId("removed", n);
          return h("li", {},
            h("span", {}, n),
            can && h("div", { class: "rowacts" },
              h("button", { id: `${rid}-restore`, onclick: () => act("watch", [n], null, `${n} de nouveau suivi`) }, "Suivre à nouveau")));
        })))),
    other.length > 0 && h("section", { class: "suivi-secondary" },
      collapsible("other", "other-mutes-section", "Autres sourdines", other.length,
        h("ul", { class: "plist" }, other.map((m) => {
          const oid = keyId("other", m.key);
          return h("li", {},
            h("span", {}, m.key),
            h("span", { class: "meta" }, `jusqu'au ${day(m.until)}`),
            can && h("div", { class: "rowacts" },
              h("button", { id: `${oid}-unmute`, onclick: () => act("unmute", [m.key], null, "Sourdine levée", ["mute", 7]) }, "Réactiver")));
        })))),
    h("section", { id: "seuil", tabindex: "-1" },
      h("h2", {}, "Seuil d'alerte"),
      h("p", {}, `Alerte immédiate à partir d'un CVSS de ${score(current)}. En dessous, la faille attend le digest du matin.`),
      h("div", { class: "seuil-card" },
        can
          ? h("form", {
            class: "th-form",
            onsubmit: (e) => {
              e.preventDefault();
              const v = Number(e.target.elements.th.value);
              draftThreshold = null;
              e.target.elements.th.dataset.original = e.target.elements.th.value;
              act("threshold", [], v, `Seuil réglé sur ${score(v)}`, ["threshold", S.raw.watchlist.threshold_override]);
            },
          },
          h("div", { class: "th-controls" },
            h("label", { class: "field", for: "threshold" }, "CVSS minimum (0 à 10)", thNumber),
            h("div", { class: "th-range-wrap" },
              h("label", { class: "field", for: "threshold-range" }, "Ajuster avec le curseur", rangeInput),
              h("div", { class: "th-scale", "aria-hidden": "true" },
                h("span", {}, "0"), h("span", {}, "5"), h("span", {}, "10")))),
          previewBox,
          h("div", { class: "th-actions" },
            h("button", { id: "threshold-save", class: "primary" }, "Enregistrer"),
            w.threshold_override != null && h("button", {
              id: "threshold-default",
              type: "button",
              class: "ghost",
              onclick: () => {
                draftThreshold = null;
                if (thNumber) thNumber.value = thNumber.dataset.original ?? String(current);
                act("threshold", [], null, "Seuil par défaut rétabli", ["threshold", w.threshold_override]);
              },
            }, "Valeur par défaut")))
          : previewBox)));

  updateList();
  renderThresholdPreview(previewBox, recent, current, initialSelected, can, rangeInput);

  // main.js restaure #threshold (et le champ actif) juste après render() :
  // on resynchronise le curseur et l'aperçu sur la valeur restaurée.
  if (can) {
    queueMicrotask(() => {
      if (!thNumber.isConnected || !rangeInput.isConnected || !previewBox.isConnected) return;
      const restored = thNumber.value;
      draftThreshold = restored !== thNumber.dataset.original ? restored : null;
      const val = parseThreshold(restored);
      if (val != null) rangeInput.value = val;
      renderThresholdPreview(previewBox, recent, current, val, can, rangeInput);
    });
  }
}
