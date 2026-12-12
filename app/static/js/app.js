/* TrustVault Client-Side UX Helpers (Strict CSP compatible, no inline scripts) */

(function () {
  "use strict";

  // Mobile sidebar toggle
  const menuBtn = document.getElementById("mobile-menu-toggle");
  const sidebar = document.getElementById("app-sidebar");
  if (menuBtn && sidebar) {
    menuBtn.addEventListener("click", function () {
      sidebar.classList.toggle("open");
    });
  }

  // Loading states on form submit
  document.querySelectorAll("form[data-loading-text]").forEach(function (form) {
    form.addEventListener("submit", function () {
      const btn = form.querySelector('button[type="submit"]');
      if (btn) {
        btn.disabled = true;
        btn.textContent = form.getAttribute("data-loading-text") || "Processing...";
      }
    });
  });

  // Confirmation modal for destructive actions (Revoke / Delete)
  const backdrop = document.getElementById("confirm-modal-backdrop");
  const modalTitle = document.getElementById("confirm-modal-title");
  const modalBody = document.getElementById("confirm-modal-body");
  const confirmBtn = document.getElementById("confirm-modal-submit");
  const cancelBtn = document.getElementById("confirm-modal-cancel");

  let pendingForm = null;

  function closeModal() {
    if (backdrop) {
      backdrop.classList.remove("open");
    }
    pendingForm = null;
  }

  document.querySelectorAll("form[data-confirm-title]").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      if (form.dataset.confirmed === "true") {
        return;
      }
      event.preventDefault();
      pendingForm = form;
      if (modalTitle) {
        modalTitle.textContent = form.getAttribute("data-confirm-title") || "Confirm Action";
      }
      if (modalBody) {
        modalBody.textContent = form.getAttribute("data-confirm-message") || "Are you sure?";
      }
      if (confirmBtn) {
        confirmBtn.textContent = form.getAttribute("data-confirm-cta") || "Confirm";
      }
      if (backdrop) {
        backdrop.classList.add("open");
      }
    });
  });

  if (confirmBtn) {
    confirmBtn.addEventListener("click", function () {
      if (pendingForm) {
        pendingForm.dataset.confirmed = "true";
        confirmBtn.disabled = true;
        pendingForm.submit();
      }
    });
  }

  if (cancelBtn) {
    cancelBtn.addEventListener("click", closeModal);
  }

  if (backdrop) {
    backdrop.addEventListener("click", function (event) {
      if (event.target === backdrop) {
        closeModal();
      }
    });
  }
})();
