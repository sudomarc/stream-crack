(() => {
  "use strict";

  const root = document.documentElement;
  const themeButton = document.querySelector(".theme-toggle");
  const menuButton = document.querySelector(".menu-toggle");
  const mobileMenu = document.querySelector("#mobile-menu");

  function setTheme(theme, persist = false) {
    const safeTheme = theme === "light" ? "light" : "dark";
    root.dataset.theme = safeTheme;

    if (themeButton) {
      const nextTheme = safeTheme === "dark" ? "clair" : "sombre";
      themeButton.setAttribute("aria-label", "Activer le thème " + nextTheme);
      themeButton.setAttribute("aria-pressed", String(safeTheme === "light"));
      themeButton.title = "Activer le thème " + nextTheme;
    }

    if (persist) {
      try {
        window.localStorage.setItem("streamcrack-theme", safeTheme);
      } catch {
        // Theme selection still works when storage is unavailable.
      }
    }
  }

  let preferredTheme = "dark";
  try {
    const savedTheme = window.localStorage.getItem("streamcrack-theme");
    if (savedTheme === "light" || savedTheme === "dark") {
      preferredTheme = savedTheme;
    } else if (window.matchMedia?.("(prefers-color-scheme: light)").matches) {
      preferredTheme = "light";
    }
  } catch {
    if (window.matchMedia?.("(prefers-color-scheme: light)").matches) {
      preferredTheme = "light";
    }
  }
  setTheme(preferredTheme);

  themeButton?.addEventListener("click", () => {
    setTheme(root.dataset.theme === "dark" ? "light" : "dark", true);
  });

  function closeMenu() {
    if (!menuButton || !mobileMenu) return;
    menuButton.setAttribute("aria-expanded", "false");
    menuButton.setAttribute("aria-label", "Ouvrir le menu");
    mobileMenu.hidden = true;
  }

  menuButton?.addEventListener("click", () => {
    if (!mobileMenu) return;
    const isOpen = menuButton.getAttribute("aria-expanded") === "true";
    if (isOpen) {
      closeMenu();
    } else {
      mobileMenu.hidden = false;
      menuButton.setAttribute("aria-expanded", "true");
      menuButton.setAttribute("aria-label", "Fermer le menu");
    }
  });

  mobileMenu?.querySelectorAll("a").forEach((link) => {
    link.addEventListener("click", closeMenu);
  });

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeMenu();
  });

  document.addEventListener("click", (event) => {
    if (
      menuButton &&
      mobileMenu &&
      menuButton.getAttribute("aria-expanded") === "true" &&
      !menuButton.contains(event.target) &&
      !mobileMenu.contains(event.target)
    ) {
      closeMenu();
    }
  });

  const tabs = Array.from(document.querySelectorAll("[data-demo-tab]"));
  const panels = new Map(
    tabs.map((tab) => [tab.dataset.demoTab, document.getElementById(tab.getAttribute("aria-controls"))])
  );

  function activateTab(tab, moveFocus = false) {
    if (!tab) return;
    tabs.forEach((item) => {
      const active = item === tab;
      item.classList.toggle("is-active", active);
      item.setAttribute("aria-selected", String(active));
      item.tabIndex = active ? 0 : -1;
      const panel = panels.get(item.dataset.demoTab);
      if (panel) {
        panel.hidden = !active;
        panel.classList.toggle("is-active", active);
      }
    });
    if (moveFocus) tab.focus();
  }

  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => activateTab(tab));
    tab.addEventListener("keydown", (event) => {
      let nextIndex = index;
      if (event.key === "ArrowRight") nextIndex = (index + 1) % tabs.length;
      else if (event.key === "ArrowLeft") nextIndex = (index - 1 + tabs.length) % tabs.length;
      else if (event.key === "Home") nextIndex = 0;
      else if (event.key === "End") nextIndex = tabs.length - 1;
      else return;

      event.preventDefault();
      activateTab(tabs[nextIndex], true);
    });
  });
  if (tabs.length) activateTab(tabs.find((tab) => tab.getAttribute("aria-selected") === "true") || tabs[0]);

  let copyStatus = document.querySelector("#copy-status");
  if (!copyStatus) {
    copyStatus = document.createElement("span");
    copyStatus.id = "copy-status";
    copyStatus.className = "visually-hidden";
    copyStatus.setAttribute("role", "status");
    copyStatus.setAttribute("aria-live", "polite");
    document.body.append(copyStatus);
  }

  async function copyText(value) {
    if (navigator.clipboard?.writeText && window.isSecureContext) {
      try {
        await navigator.clipboard.writeText(value);
        return;
      } catch {
        // Fall back when clipboard permissions are denied.
      }
    }

    const temporary = document.createElement("textarea");
    temporary.value = value;
    temporary.setAttribute("readonly", "");
    temporary.style.position = "fixed";
    temporary.style.opacity = "0";
    temporary.style.pointerEvents = "none";
    document.body.append(temporary);
    temporary.focus();
    temporary.select();
    temporary.setSelectionRange(0, temporary.value.length);
    const copied = document.execCommand("copy");
    temporary.remove();
    if (!copied) throw new Error("Copie indisponible dans ce navigateur.");
  }

  document.querySelectorAll("[data-copy-target]").forEach((button) => {
    button.addEventListener("click", async () => {
      const targetId = button.getAttribute("data-copy-target");
      const target = targetId ? document.getElementById(targetId.replace(/^#/, "")) : null;
      if (!target) {
        copyStatus.textContent = "Commande introuvable.";
        return;
      }

      const originalLabel = button.textContent.trim();
      button.disabled = true;
      try {
        await copyText(target.textContent.trim());
        button.textContent = "Copié";
        copyStatus.textContent = "Commande copiée dans le presse-papiers.";
      } catch {
        button.textContent = "Échec";
        copyStatus.textContent = "La copie automatique a échoué. Sélectionnez la commande manuellement.";
      } finally {
        window.setTimeout(() => {
          button.textContent = originalLabel || "Copier";
          button.disabled = false;
        }, 1600);
      }
    });
  });

  document.querySelectorAll("[data-current-year]").forEach((element) => {
    element.textContent = String(new Date().getFullYear());
  });

  const revealItems = document.querySelectorAll("[data-reveal]");
  if ("IntersectionObserver" in window && revealItems.length) {
    const observer = new IntersectionObserver((entries, currentObserver) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          entry.target.classList.add("is-visible");
          currentObserver.unobserve(entry.target);
        }
      });
    }, { threshold: 0.12, rootMargin: "0px 0px -28px 0px" });

    root.classList.add("js");
    revealItems.forEach((element) => observer.observe(element));
  } else {
    revealItems.forEach((element) => element.classList.add("is-visible"));
  }
})();