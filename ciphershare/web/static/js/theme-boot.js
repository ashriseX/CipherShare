// Runs before the page paints, so a saved theme choice never flashes the other one.
(function () {
  try {
    var saved = localStorage.getItem('ciphershare-theme');
    if (saved === 'light' || saved === 'dark') {
      document.documentElement.dataset.theme = saved;
    }
  } catch (error) { /* storage unavailable: follow the system setting */ }
})();
