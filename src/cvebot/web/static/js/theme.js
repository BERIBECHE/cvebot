// Chargé avant l'affichage, pour éviter un éclair de l'autre thème
try {
  const saved = localStorage.getItem("theme");
  if (saved === "dark" || saved === "light") document.documentElement.dataset.theme = saved;
} catch { /* stockage bloqué : on suit le système */ }
