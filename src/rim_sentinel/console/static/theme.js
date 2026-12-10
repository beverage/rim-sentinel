// Sets the saved colour scheme before the page draws, so a pinned scheme never flashes the other.
"use strict";
try {
  const saved = localStorage.getItem("rim-sentinel-theme");
  if (saved === "light" || saved === "dark") document.documentElement.dataset.theme = saved;
} catch (err) {
  // Storage can be refused (a private window); the page then follows the system.
}
