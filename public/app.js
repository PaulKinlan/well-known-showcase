/* Progressive enhancement for well-known.page: copy buttons and client-side filtering. */

(() => {
  // Copy buttons for curl snippets
  document.addEventListener("click", async (event) => {
    const target = event.target;
    if (!(target instanceof Element)) return;
    const btn = target.closest("[data-copy]");
    if (!(btn instanceof HTMLButtonElement)) return;
    const text = btn.getAttribute("data-copy") || "";
    if (!text) return;
    const original = btn.textContent || "Copy";
    try {
      await navigator.clipboard.writeText(text);
      btn.textContent = "Copied";
      btn.setAttribute("data-copied", "1");
    } catch {
      btn.textContent = "Failed";
    }
    setTimeout(() => {
      btn.textContent = original;
      btn.removeAttribute("data-copied");
    }, 1400);
  });

  // Homepage category & card filter
  const homeRoot = document.querySelector("[data-filter-root]");
  if (homeRoot) {
    const input = homeRoot.querySelector("[data-filter-input]");
    const status = homeRoot.querySelector("[data-filter-status]");
    const pills = Array.from(homeRoot.querySelectorAll("[data-filter-kind]"));
    const cards = Array.from(document.querySelectorAll("[data-spec-card]"));
    const sections = Array.from(document.querySelectorAll("[data-category-section]"));
    let activeKind = "all";

    const applyHomeFilter = () => {
      const q = input instanceof HTMLInputElement ? input.value.trim().toLowerCase() : "";
      const terms = q ? q.split(/\s+/) : [];
      let shown = 0;

      for (const card of cards) {
        const kind = card.getAttribute("data-kind") || "";
        const hay = card.getAttribute("data-search") || "";
        const kindMatch = activeKind === "all" || kind === activeKind;
        const textMatch = terms.every((t) => hay.includes(t));
        const visible = kindMatch && textMatch;
        card.toggleAttribute("hidden", !visible);
        if (visible) shown += 1;
      }

      for (const sec of sections) {
        const hasVisible = sec.querySelector("[data-spec-card]:not([hidden])") !== null;
        sec.toggleAttribute("hidden", !hasVisible);
      }

      if (status instanceof HTMLElement) {
        if (q || activeKind !== "all") {
          status.hidden = false;
          status.textContent = `Showing ${shown} of ${cards.length} specs.`;
        } else {
          status.hidden = true;
        }
      }
    };

    if (input instanceof HTMLInputElement) {
      input.addEventListener("input", applyHomeFilter);
    }
    for (const pill of pills) {
      pill.addEventListener("click", () => {
        activeKind = pill.getAttribute("data-filter-kind") || "all";
        for (const p of pills) p.classList.toggle("active", p === pill);
        applyHomeFilter();
      });
    }
  }

  // /specs flat list filter
  const listRoot = document.querySelector("[data-filter-list]");
  if (listRoot) {
    const input = listRoot.querySelector("[data-list-input]");
    const status = listRoot.querySelector("[data-list-status]");
    const pills = Array.from(listRoot.querySelectorAll("[data-list-kind]"));
    const rows = Array.from(document.querySelectorAll("[data-list-row]"));
    let activeKind = "all";

    const applyListFilter = () => {
      const q = input instanceof HTMLInputElement ? input.value.trim().toLowerCase() : "";
      const terms = q ? q.split(/\s+/) : [];
      let shown = 0;

      for (const row of rows) {
        const kind = row.getAttribute("data-kind") || "";
        const hay = row.getAttribute("data-search") || "";
        const visible = (activeKind === "all" || kind === activeKind) &&
          terms.every((t) => hay.includes(t));
        row.toggleAttribute("hidden", !visible);
        if (visible) shown += 1;
      }

      if (status instanceof HTMLElement) {
        if (q || activeKind !== "all") {
          status.hidden = false;
          status.textContent = `Showing ${shown} of ${rows.length} specs.`;
        } else {
          status.hidden = true;
        }
      }
    };

    if (input instanceof HTMLInputElement) {
      input.addEventListener("input", applyListFilter);
    }
    for (const pill of pills) {
      pill.addEventListener("click", () => {
        activeKind = pill.getAttribute("data-list-kind") || "all";
        for (const p of pills) p.classList.toggle("active", p === pill);
        applyListFilter();
      });
    }
  }

  // IANA table filter
  const ianaRoot = document.querySelector("[data-iana-filter]");
  if (ianaRoot) {
    const input = ianaRoot.querySelector("[data-iana-input]");
    const select = ianaRoot.querySelector("[data-iana-status]");
    const rows = Array.from(document.querySelectorAll("[data-iana-row]"));

    const applyIanaFilter = () => {
      const q = input instanceof HTMLInputElement ? input.value.trim().toLowerCase() : "";
      const st = select instanceof HTMLSelectElement ? select.value : "all";
      const terms = q ? q.split(/\s+/) : [];
      for (const row of rows) {
        const rowStatus = row.getAttribute("data-status") || "";
        const hay = row.getAttribute("data-search") || "";
        const visible = (st === "all" || rowStatus === st) && terms.every((t) => hay.includes(t));
        row.toggleAttribute("hidden", !visible);
      }
    };

    if (input instanceof HTMLInputElement) {
      input.addEventListener("input", applyIanaFilter);
    }
    if (select instanceof HTMLSelectElement) {
      select.addEventListener("change", applyIanaFilter);
    }
  }
})();
