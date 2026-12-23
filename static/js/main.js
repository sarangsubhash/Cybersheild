/* CyberShield frontend interactions */
document.addEventListener("DOMContentLoaded", () => {
  // Mobile sidebar drawer toggle
  const sidebar = document.getElementById("sidebar");
  const backdrop = document.getElementById("sidebarBackdrop");
  const toggleBtn = document.getElementById("sidebarToggle");

  if (toggleBtn && sidebar && backdrop) {
    const closeSidebar = () => {
      sidebar.classList.remove("open");
      backdrop.classList.remove("open");
    };
    toggleBtn.addEventListener("click", () => {
      sidebar.classList.toggle("open");
      backdrop.classList.toggle("open");
    });
    backdrop.addEventListener("click", closeSidebar);
  }

  // Auto-fill target port preset hint on Network Scanner page
  const presetSelect = document.getElementById("portPresetSelect");
  const customPortsInput = document.getElementById("customPortsInput");
  if (presetSelect && customPortsInput) {
    presetSelect.addEventListener("change", () => {
      const selected = presetSelect.options[presetSelect.selectedIndex];
      const sample = selected.getAttribute("data-ports") || "";
      if (sample) {
        customPortsInput.placeholder = `Preset active (${sample}) — or override e.g. 22,80,443,8000-8010`;
      }
    });
  }

  // Loading feedback for scanning forms
  document.querySelectorAll("form[data-loading-text]").forEach((form) => {
    form.addEventListener("submit", () => {
      const btn = form.querySelector("button[type='submit']");
      if (btn && !btn.disabled) {
        const text = form.getAttribute("data-loading-text");
        btn.disabled = true;
        btn.innerHTML = `<span class="spinner-border spinner-border-sm me-2" role="status" aria-hidden="true"></span>${text}`;
      }
    });
  });

  // Live table text filter for quick client-side lookup
  document.querySelectorAll("[data-table-filter]").forEach((input) => {
    const targetSelector = input.getAttribute("data-table-filter");
    const table = document.querySelector(targetSelector);
    if (!table) return;
    input.addEventListener("input", () => {
      const term = input.value.trim().toLowerCase();
      table.querySelectorAll("tbody tr").forEach((row) => {
        const match = row.textContent.toLowerCase().includes(term);
        row.style.display = match ? "" : "none";
      });
    });
  });

  // Quick target chips (Network Scanner / Website Checker)
  document.querySelectorAll("[data-fill-input]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-fill-input");
      const val = btn.getAttribute("data-fill-value");
      const el = document.getElementById(targetId);
      if (el && val !== null) {
        el.value = val;
        el.focus();
      }
    });
  });

  // Live clock in topbar
  const clockEl = document.getElementById("liveClock");
  if (clockEl) {
    const updateClock = () => {
      const now = new Date();
      clockEl.textContent = now.toLocaleString(undefined, {
        month: "short",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      });
    };
    updateClock();
    setInterval(updateClock, 1000);
  }
});
