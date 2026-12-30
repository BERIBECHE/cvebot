import { add, h, s, age, day, link, plural, toast, score, LEVELS } from "../dom.js";
import { S, cancel } from "../store.js";

const TYPES = {
  done: "Traité",
  undo: "Rouvrir",
  mute: "Sourdine",
  unmute: "Lever la sourdine",
  watch: "Suivre",
  unwatch: "Ne plus suivre",
  absent: "Je n'ai pas ce produit",
  present: "Remis dans les alertes",
  threshold: "Seuil d'alerte",
};

const LATE_MS = 36e5; // 1 heure
const STUCK_MS = 10 * 60 * 1000; // 10 minutes
const DIGEST_LIMIT = 8;

const DIGEST_GROUPS = [
  { key: "cve", label: "Failles", count: (n) => plural(n, "faille") },
  { key: "vendor", label: "Avis éditeur", count: (n) => plural(n, "avis éditeur", "avis éditeur") },
  { key: "certfr", label: "CERT-FR", count: (n) => plural(n, "avis du CERT-FR", "avis du CERT-FR") },
];

const SHAPES = {
  ok: "M12 3a9 9 0 1 0 0 18 9 9 0 1 0 0-18M8.3 12.2l2.5 2.5 4.9-5.3",
  late: "M12 3.5l9.4 16.3H2.6zM12 9.4v4.6M12 16.9h.01",
  down: "M7.8 3h8.4L21 7.8v8.4L16.2 21H7.8L3 16.2V7.8zM9.2 9.2l5.6 5.6M14.8 9.2l-5.6 5.6",
  idle: "M12 4a8 8 0 1 0 0 16 8 8 0 1 0 0-16",
  queued: "M12 3.5l8.5 8.5-8.5 8.5L3.5 12z",
  arrow: "M4 12h15M14 7l5 5-5 5",
};

// État d'affichage conservé entre les rafraîchissements de 60 s
const expandedGroups = new Set();

function shape(name, cls = "") {
  return s(
    "svg",
    { viewBox: "0 0 24 24", class: `icon sante-shape ${cls}`.trim(), "aria-hidden": "true", focusable: "false" },
    s("path", { d: SHAPES[name] })
  );
}

function describe(a) {
  const targets = a.targets || [];
  const what = a.type === "threshold"
    ? (a.value == null ? "valeur par défaut" : score(a.value))
    : targets.length > 3
      ? plural(targets.length, "élément")
      : targets.join(", ");
  return `${TYPES[a.type] || a.type} : ${what}${a.type === "mute" ? `, ${a.value} jours` : ""}`;
}

function parseMs(iso) {
  if (!iso) return NaN;
  const ms = new Date(iso).getTime();
  return Number.isFinite(ms) ? ms : NaN;
}

function exactDate(iso) {
  const ms = parseMs(iso);
  if (!Number.isFinite(ms)) return null;
  return new Date(ms).toLocaleString("fr-FR", {
    day: "numeric",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function dateValue(iso) {
  const abs = exactDate(iso);
  if (!abs) return h("span", { class: "sante-date-val" }, "jamais");
  return h(
    "span",
    { class: "sante-date-val" },
    h("time", { datetime: iso }, age(iso)),
    " ",
    h("small", { class: "sante-abs" }, `(${abs})`)
  );
}

function digestDate(iso) {
  if (!iso || !Number.isFinite(parseMs(iso))) return "aucun";
  return h("time", { datetime: iso }, day(iso));
}

function sinceText(iso) {
  if (!iso || !Number.isFinite(parseMs(iso))) return "date inconnue";
  const a = age(iso);
  return a === "à l'instant" ? a : `depuis ${a.replace("il y a ", "")}`;
}

function findError(errors, matchers) {
  return errors.find((e) => {
    const src = String(e.source || "").toLowerCase();
    return matchers.some((m) => src.includes(m));
  });
}

function digestType(q) {
  return q.type === "certfr" ? "certfr" : q.type === "vendor" ? "vendor" : "cve";
}

function slug(raw) {
  return String(raw || "")
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48) || "item";
}

function uniqueId(base, used) {
  let id = base;
  let i = 2;
  while (used.has(id)) id = `${base}-${i++}`;
  used.add(id);
  return id;
}

function badge(kind, text) {
  return h("span", { class: `sante-badge is-${kind}` }, shape(kind), h("span", {}, text));
}

function renderVerdict(H, late, errors) {
  const hasErr = errors.length > 0;
  let kind = "ok";
  let title = "Tout fonctionne";
  let detail = `Dernier passage ${age(H.last_run)}. Le bot tourne environ toutes les 2 minutes.`;
  let todo = null;

  if (late && hasErr) {
    kind = "down";
    title = `Bot en retard et ${plural(errors.length, "source")} en panne`;
    detail = H.last_run
      ? `Le bot n'a pas tourné depuis plus d'une heure (dernier passage ${age(H.last_run)}).`
      : "Aucun passage du bot n'est enregistré.";
    todo = "À faire : vérifie les GitHub Actions et les sources en panne ci-dessous.";
  } else if (late) {
    kind = "late";
    title = "Bot en retard";
    detail = H.last_run
      ? `Le bot n'a pas tourné depuis plus d'une heure (dernier passage ${age(H.last_run)}).`
      : "Aucun passage du bot n'est enregistré.";
    todo = "À faire : vérifie les GitHub Actions.";
  } else if (hasErr) {
    kind = "down";
    title = `${plural(errors.length, "source")} en panne`;
    detail = `Dernier passage ${age(H.last_run)}. Le bot réessaie à chaque passage.`;
    todo = "À faire : si la panne dure, vérifie la source concernée ou les journaux GitHub Actions.";
  }

  const lastRunAbs = exactDate(H.last_run);
  return h(
    "div",
    { class: `sante-verdict is-${kind}`, role: "region", "aria-label": "Verdict de santé du bot" },
    h("div", { class: "sante-verdict-icon" }, shape(kind)),
    h(
      "div",
      { class: "sante-verdict-body" },
      h("p", { class: "sante-verdict-title" }, title),
      h("p", { class: "sante-verdict-detail" }, detail),
      todo && h("p", { class: "sante-verdict-todo" }, todo)
    ),
    lastRunAbs && h("div", { class: "sante-verdict-time" }, h("span", {}, "Dernier passage"), h("time", { datetime: H.last_run }, lastRunAbs))
  );
}

function renderSourceRow(label, lastCheck, err) {
  return h(
    "li",
    { class: `sante-source ${err ? "is-down" : "is-neutral"}` },
    h(
      "div",
      { class: "sante-source-head" },
      h("strong", {}, label),
      err ? badge("down", "En panne") : badge("idle", "Aucune erreur")
    ),
    err && h("p", { class: "sante-source-err" }, `Signalée ${sinceText(err.since)}.`),
    h("p", { class: "sante-meta-line" }, h("span", { class: "sante-meta-k" }, "Dernière vérif. : "), dateValue(lastCheck))
  );
}

function renderChain(H, queue, late, errors, st) {
  const cveErr = findError(errors, ["cve.org", "cveorg"]);
  const nvdErr = findError(errors, ["nvd"]);
  const readCount = ((st.nvd || 0) + (st.cveorg || 0)).toLocaleString("fr-FR");
  const hasRun = Boolean(H.last_run);
  const botKind = !hasRun || late ? "late" : "ok";
  const botLabel = !hasRun ? "Aucun passage" : late ? "En retard" : "Actif";
  const outKind = queue.length > 0 ? "queued" : "idle";
  const outLabel = queue.length > 0 ? "En file" : "File vide";

  return h(
    "section",
    { class: "sante-section", id: "sante-chaine", "aria-labelledby": "sante-chaine-titre" },
    h("h2", { id: "sante-chaine-titre" }, "La chaîne de veille"),
    h(
      "ol",
      { class: "sante-chain" },
      h(
        "li",
        { class: "sante-node sante-node-sources" },
        h("h3", { class: "sante-node-title" }, "Sources"),
        h(
          "ul",
          { class: "sante-sources" },
          renderSourceRow("cve.org", H.last_cveorg_check, cveErr),
          renderSourceRow("NVD", H.last_nvd_check, nvdErr)
        )
      ),
      h("li", { class: "sante-arrow", "aria-hidden": "true" }, shape("arrow")),
      h(
        "li",
        { class: `sante-node is-${botKind}` },
        h("div", { class: "sante-node-head" }, h("h3", { class: "sante-node-title" }, "Bot"), badge(botKind, botLabel)),
        h(
          "dl",
          { class: "sante-node-facts" },
          h("dt", {}, "Dernier passage"),
          h("dd", {}, dateValue(H.last_run)),
          h("dt", {}, "Fiches lues"),
          h("dd", {}, hasRun ? readCount : "–"),
          h("dt", {}, "Rythme"),
          h("dd", {}, "Toutes les 2 min env.")
        )
      ),
      h("li", { class: "sante-arrow", "aria-hidden": "true" }, shape("arrow")),
      h(
        "li",
        { class: `sante-node is-${outKind}` },
        h("div", { class: "sante-node-head" }, h("h3", { class: "sante-node-title" }, "Alertes et digest"), badge(outKind, outLabel)),
        h(
          "dl",
          { class: "sante-node-facts" },
          h("dt", {}, "Alertes (dernier passage)"),
          h("dd", {}, plural(st.alerts || 0, "alerte")),
          h("dt", {}, "Dernier digest"),
          h("dd", {}, digestDate(H.last_digest)),
          h("dt", {}, "En attente du digest"),
          h("dd", {}, queue.length ? plural(queue.length, "élément") : "Rien en attente")
        )
      )
    ),
    errors.length > 0 && h(
      "div",
      { class: "sante-errors", role: "region", "aria-labelledby": "sante-errors-titre" },
      h("h3", { id: "sante-errors-titre" }, "Sources en panne signalées"),
      h(
        "ul",
        { class: "plist sante-error-list" },
        errors.map((e) => h(
          "li",
          {},
          h("span", { class: "sante-error-src" }, shape("down"), h("strong", {}, e.source)),
          h(
            "span",
            { class: "meta" },
            sinceText(e.since),
            exactDate(e.since) && h("time", { datetime: e.since }, ` (${exactDate(e.since)})`)
          )
        ))
      )
    )
  );
}

function renderPending(H, pending, canAct) {
  const lastRunMs = parseMs(H.last_run);
  return h(
    "section",
    { class: "sante-section sante-actions", id: "sante-actions", "aria-labelledby": "sante-actions-titre" },
    h("h2", { id: "sante-actions-titre" }, "Actions en attente"),
    h("p", { class: "sante-explain" }, "Une action quitte cette liste dès que le bot l'a appliquée."),
    !canAct
      ? h("p", { class: "sante-empty" }, "La file d'actions n'est pas joignable : l'interface est en lecture seule. Vérifie le dépôt cvebot-actions et son jeton.")
      : !pending.length
        ? h("p", { class: "sante-empty" }, "Aucune action en attente. Tes clics apparaissent ici jusqu'au prochain passage du bot.")
        : h(
            "ul",
            { class: "sante-tracker" },
            pending.map((a) => {
              const createdMs = parseMs(a.created_at);
              const waitedMs = Number.isFinite(createdMs) ? Date.now() - createdMs : 0;
              const stuck = !a.temp && Number.isFinite(createdMs) && waitedMs > STUCK_MS && Number.isFinite(lastRunMs) && lastRunMs > createdMs;
              const desc = describe(a);
              const secondKind = a.temp ? "idle" : stuck ? "late" : "queued";
              const secondLabel = a.temp ? "Envoi en cours" : stuck ? "Toujours en attente" : "En attente du bot";
              return h(
                "li",
                { class: `sante-action-item ${stuck ? "is-stuck" : ""}` },
                h(
                  "div",
                  { class: "sante-action-main" },
                  h("p", { class: "sante-action-desc" }, desc),
                  h(
                    "div",
                    { class: "sante-steps" },
                    h("span", { class: "sante-step is-ok" }, shape("ok"), h("span", {}, "Envoyé")),
                    h("span", { class: "sante-step-line", "aria-hidden": "true" }),
                    h("span", { class: `sante-step is-${secondKind}` }, shape(secondKind), h("span", {}, secondLabel)),
                    a.created_at && h(
                      "span",
                      { class: "sante-action-age" },
                      h("time", { datetime: a.created_at }, age(a.created_at))
                    )
                  ),
                  stuck && h(
                    "p",
                    { class: "sante-stuck-note" },
                    shape("late"),
                    h("span", {}, "En attente depuis plus de 10 minutes alors que le bot a déjà tourné depuis. Vérifie les GitHub Actions.")
                  )
                ),
                h(
                  "div",
                  { class: "rowacts" },
                  h(
                    "button",
                    {
                      id: `cancel-${a.id}`,
                      disabled: a.temp,
                      "aria-label": `Annuler : ${desc}`,
                      onclick: async () => {
                        try {
                          toast((await cancel(a)) ? "Action annulée." : "Trop tard : le bot l'a déjà prise en compte.");
                        } catch (e) {
                          toast(`Annulation impossible : ${e.message}`);
                        }
                      },
                    },
                    "Annuler"
                  )
                )
              );
            })
          )
  );
}

function renderDigestItem(q, groupKey, byId, usedIds) {
  const title = q.title || q.id || "Sans titre";
  const isCve = /^CVE-/.test(q.id || "");
  const itemId = uniqueId(`digest-item-${groupKey}-${slug(q.id || q.link || title)}`, usedIds);
  let target;
  if (isCve) {
    target = h("a", { id: itemId, href: `#/cve/${q.id}` }, title);
  } else if (q.link) {
    target = link(q.link, title);
    if (target.tagName === "A") target.id = itemId;
  } else {
    target = h("span", {}, title);
  }

  let meta;
  if (groupKey === "certfr") {
    meta = h("span", { class: "meta" }, "CERT-FR");
  } else if (groupKey === "vendor") {
    meta = h("span", { class: "meta" }, "Avis éditeur");
  } else {
    const level = isCve ? byId?.get(q.id)?.level : null;
    meta = h(
      "span",
      { class: "meta sante-cve-meta" },
      level && LEVELS[level] && h("span", { class: `sev l${level}` }, LEVELS[level]),
      h("span", {}, `CVSS ${score(q.cvss)}`)
    );
  }

  return h("li", {}, target, meta);
}

function renderDigest(queue, byId, usedIds) {
  const grouped = { cve: [], vendor: [], certfr: [] };
  for (const q of queue) grouped[digestType(q)].push(q);

  const present = DIGEST_GROUPS.filter((g) => grouped[g.key].length);
  const counts = present.map((g) => g.count(grouped[g.key].length)).join(", ");

  return h(
    "section",
    { class: "sante-section sante-digest", id: "sante-digest", "aria-labelledby": "sante-digest-titre" },
    h("h2", { id: "sante-digest-titre" }, "Prochain récapitulatif"),
    h(
      "p",
      { class: "sante-digest-summary" },
      queue.length
        ? `${present.length > 1 ? `${plural(queue.length, "élément")} : ` : ""}${counts} pour le prochain récapitulatif.`
        : "Rien en attente pour le prochain récapitulatif."
    ),
    queue.length > 0 && h(
      "div",
      { class: "sante-digest-groups" },
      DIGEST_GROUPS.map((g) => {
        const items = grouped[g.key];
        if (!items.length) return null;
        const expanded = expandedGroups.has(g.key);
        const visible = expanded ? items : items.slice(0, DIGEST_LIMIT);
        const rest = items.length - DIGEST_LIMIT;
        const listId = `digest-list-${g.key}`;
        return h(
          "section",
          { class: "sante-dgroup", "aria-labelledby": `digest-head-${g.key}` },
          h(
            "div",
            { class: "sante-dgroup-head" },
            h("h3", { id: `digest-head-${g.key}` }, g.label),
            h("span", { class: "sante-count" }, items.length.toLocaleString("fr-FR"))
          ),
          h(
            "ul",
            { class: "plist sante-dlist", id: listId },
            visible.map((q) => renderDigestItem(q, g.key, byId, usedIds))
          ),
          rest > 0 && h(
            "button",
            {
              id: `digest-more-${g.key}`,
              class: "sante-more",
              "aria-expanded": String(expanded),
              "aria-controls": listId,
              onclick: () => {
                if (expandedGroups.has(g.key)) expandedGroups.delete(g.key);
                else expandedGroups.add(g.key);
                S.redraw();
              },
            },
            expanded ? `Afficher seulement les ${DIGEST_LIMIT} premiers` : rest === 1 ? "Afficher 1 autre" : `Afficher les ${rest} autres`
          )
        );
      })
    )
  );
}

function renderQuiet(H) {
  const fmt = (n) => (n == null ? "–" : n.toLocaleString("fr-FR"));
  return h(
    "section",
    { class: "sante-quiet", id: "sante-chiffres", "aria-labelledby": "sante-chiffres-titre" },
    h("h2", { id: "sante-chiffres-titre" }, "Autres chiffres"),
    h(
      "dl",
      { class: "sante-quiet-facts" },
      h("div", { class: "sante-quiet-pair" }, h("dt", {}, "Failles exploitées connues (CISA)"), h("dd", {}, fmt(H.kev_known))),
      h("div", { class: "sante-quiet-pair" }, h("dt", {}, "Traductions en cache"), h("dd", {}, fmt(H.translations)))
    )
  );
}

export function render(root) {
  const { health: H, digest_queue: queue = [], pending = [], canAct, byId } = S.view;
  const errors = H.errors || [];
  const late = !H.last_run || Date.now() - new Date(H.last_run) > LATE_MS;
  const st = H.last_run_stats || {};
  const usedIds = new Set();

  add(
    root,
    h(
      "header",
      { class: "phead sante-head" },
      h("h1", {}, "Santé du bot"),
      renderVerdict(H, late, errors)
    ),
    renderChain(H, queue, late, errors, st),
    renderPending(H, pending, canAct),
    renderDigest(queue, byId, usedIds),
    renderQuiet(H)
  );
}
