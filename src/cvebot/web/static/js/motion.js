// Transitions des maquettes : élément partagé liste → fiche, lignes qui entrent, sortent et se rangent.
const reduced = matchMedia("(prefers-reduced-motion: reduce)");
const EASE = "cubic-bezier(.2,.72,.24,1)";

export const animate = (el, frames, duration = 210) => (!reduced.matches && el?.animate ? el.animate(frames, { duration, easing: EASE }) : null);
export const enter = (el, x = 0, y = 9) => animate(el, [{ opacity: 0, transform: `translate(${x}px,${y}px)` }, { opacity: 1, transform: "none" }]);

const seen = (r, b) => r.height > 0 && r.top < b.bottom && r.bottom > b.top;

// Relève les lignes visibles avant un réaffichage ; renvoie la fonction à appeler après.
export function capture(root) {
  const before = new Map();
  if (!reduced.matches) {
    const box = { top: 0, bottom: innerHeight };
    for (const el of root.querySelectorAll("[data-key]")) {
      const rect = el.getBoundingClientRect();
      if (seen(rect, box)) before.set(el.dataset.key, { rect, el });
    }
  }
  return () => {
    if (!before.size) return;
    const box = { top: 0, bottom: innerHeight };
    for (const el of root.querySelectorAll("[data-key]")) {
      const rect = el.getBoundingClientRect();
      const old = before.get(el.dataset.key);
      before.delete(el.dataset.key);
      if (!seen(rect, box)) continue;
      if (!old) enter(el);
      else if (Math.abs(old.rect.top - rect.top) > 1) animate(el, [{ transform: `translateY(${old.rect.top - rect.top}px)` }, { transform: "none" }], 260);
    }
    for (const { el, rect } of before.values()) {
      el.classList.add("leaving");
      el.inert = true;
      el.removeAttribute("data-key");
      el.querySelectorAll("[id]").forEach((n) => n.removeAttribute("id"));
      el.removeAttribute("id");
      el.style.top = `${rect.top}px`;
      el.style.left = `${rect.left}px`;
      el.style.width = `${rect.width}px`;
      document.body.append(el);
      const out = animate(el, [{ opacity: 1 }, { opacity: 0, transform: "translateX(-22px)" }], 160);
      if (out) out.finished.finally(() => el.remove()); else el.remove();
    }
  };
}

// L'élément nommé par `from` se transforme en celui nommé par `to`. Sans View Transitions : simple apparition.
export function morph(from, change, to, fallback) {
  if (!document.startViewTransition || reduced.matches) {
    change();
    enter(fallback?.());
    return;
  }
  const prev = from?.();
  if (prev) prev.style.viewTransitionName = "product";
  let next;
  const vt = document.startViewTransition(() => {
    if (prev) prev.style.viewTransitionName = "";
    change();
    next = to?.();
    if (next) next.style.viewTransitionName = "product";
  });
  vt.finished.finally(() => { if (next) next.style.viewTransitionName = ""; });
}
