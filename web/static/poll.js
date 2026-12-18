/* Offline-safe periodic partial refresher (works with zero external CDN dependencies). */
(function () {
  function pollElement(el) {
    const url = el.getAttribute("data-poll-url");
    const intervalMs = parseInt(el.getAttribute("data-poll-ms") || "10000", 10);
    if (!url || !intervalMs) return;

    async function refresh() {
      if (document.hidden) return;
      try {
        const res = await fetch(url, { headers: { "HX-Request": "true" }, cache: "no-store" });
        if (!res.ok) return;
        const html = await res.text();
        el.innerHTML = html;
      } catch (_err) {
        // Keep last rendered state if LAN server is temporarily restarting.
      }
    }

    setInterval(refresh, intervalMs);
  }

  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("[data-poll-url]").forEach(pollElement);
  });
})();
