// Chargé avant l'affichage, pour éviter un éclair de l'autre thème. Clair par défaut.
try {
  document.documentElement.dataset.theme = localStorage.getItem("theme") === "dark" ? "dark" : "light";
} catch { document.documentElement.dataset.theme = "light"; }
