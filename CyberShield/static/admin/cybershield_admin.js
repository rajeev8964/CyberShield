"use strict";

document.addEventListener("DOMContentLoaded", function () {
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const sidebar = document.getElementById("nav-sidebar");
  const sidebarFilter = document.getElementById("nav-filter");
  const main = document.querySelector(".main");

  function getCookie(name) {
    const cookie = document.cookie
      .split("; ")
      .find((item) => item.startsWith(name + "="));
    return cookie ? decodeURIComponent(cookie.slice(name.length + 1)) : "";
  }

  function showToast(message, isError) {
    const toast = document.querySelector("[data-cs-toast]");
    if (!toast) return;
    toast.textContent = message;
    toast.classList.toggle("cs-toast-error", Boolean(isError));
    toast.hidden = false;
    requestAnimationFrame(() => toast.classList.add("cs-toast-visible"));
    window.setTimeout(() => {
      toast.classList.remove("cs-toast-visible");
      window.setTimeout(() => {
        toast.hidden = true;
      }, 180);
    }, 3200);
  }

  function updateClock() {
    document.querySelectorAll("[data-ist-clock]").forEach((clock) => {
      clock.textContent =
        new Intl.DateTimeFormat("en-IN", {
          dateStyle: "medium",
          timeStyle: "short",
          timeZone: "Asia/Kolkata",
        }).format(new Date()) + " IST";
      clock.dateTime = new Date().toISOString();
    });
  }

  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem("cybershield-theme", theme);
    } catch (error) {
      console.warn("Theme preference could not be saved.", error);
    }
  }

  function initializeTheme() {
    let savedTheme = "";
    try {
      savedTheme = localStorage.getItem("cybershield-theme") || "";
    } catch (error) {
      console.warn("Theme preference could not be read.", error);
    }
    const theme =
      savedTheme ||
      (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    applyTheme(theme);
  }

  function closeDropdowns(except) {
    document.querySelectorAll("[data-cs-dropdown]").forEach((dropdown) => {
      if (dropdown === except) return;
      dropdown.classList.remove("cs-dropdown-visible");
      window.setTimeout(() => {
        if (!dropdown.classList.contains("cs-dropdown-visible")) {
          dropdown.hidden = true;
        }
      }, 180);
      const name = dropdown.dataset.csDropdown;
      const toggle = document.querySelector(
        `[data-cs-dropdown-toggle="${name}"]`
      );
      if (toggle) toggle.setAttribute("aria-expanded", "false");
    });
  }

  function initializeDropdowns() {
    document.querySelectorAll("[data-cs-dropdown-toggle]").forEach((toggle) => {
      toggle.addEventListener("click", (event) => {
        event.stopPropagation();
        const name = toggle.dataset.csDropdownToggle;
        const dropdown = document.querySelector(
          `[data-cs-dropdown="${name}"]`
        );
        if (!dropdown) return;
        const willOpen = dropdown.hidden;
        closeDropdowns(dropdown);
        dropdown.hidden = !willOpen;
        if (willOpen) {
          requestAnimationFrame(() =>
            dropdown.classList.add("cs-dropdown-visible")
          );
        } else {
          dropdown.classList.remove("cs-dropdown-visible");
        }
        toggle.setAttribute("aria-expanded", willOpen ? "true" : "false");
      });
    });
    document.addEventListener("click", () => closeDropdowns());
  }

  function initializeSidebarFilter() {
    if (!sidebar || !sidebarFilter) return;
    sidebarFilter.addEventListener("input", () => {
      const query = sidebarFilter.value.trim().toLocaleLowerCase();
      sidebar.querySelectorAll(".cs-sidebar-group").forEach((group) => {
        let visibleLinks = 0;
        group.querySelectorAll("li").forEach((item) => {
          const matches = item.textContent.toLocaleLowerCase().includes(query);
          item.hidden = !matches;
          if (matches) visibleLinks += 1;
        });
        group.hidden = visibleLinks === 0;
      });
    });
  }

  function updateActiveNavigation(url) {
    const current = new URL(url, window.location.origin);
    document.querySelectorAll("#nav-sidebar a[data-cs-spa-link]").forEach((link) => {
      const linkUrl = new URL(link.href, window.location.origin);
      const active =
        linkUrl.pathname === current.pathname &&
        (linkUrl.search === current.search ||
          linkUrl.pathname === "/admin/" ||
          current.pathname === "/admin/");
      if (active) {
        link.setAttribute("aria-current", "page");
      } else {
        link.removeAttribute("aria-current");
      }
    });
  }

  function animateDashboard() {
    if (reducedMotion) return;
    document.querySelectorAll("[data-cs-counter]").forEach((counter) => {
      const original = counter.textContent.trim();
      if (!/^\d[\d,]*$/.test(original)) return;
      const target = Number(original.replace(/,/g, ""));
      if (!Number.isSafeInteger(target) || target === 0) return;
      const startedAt = performance.now();
      const duration = 420;
      const tick = (now) => {
        const progress = Math.min((now - startedAt) / duration, 1);
        const eased = 1 - Math.pow(1 - progress, 3);
        counter.textContent = Math.round(target * eased).toLocaleString("en-IN");
        if (progress < 1) requestAnimationFrame(tick);
      };
      counter.textContent = "0";
      requestAnimationFrame(tick);
    });
    requestAnimationFrame(() => {
      document
        .querySelectorAll(".cs-bar, .cs-client-bar span, .cs-progress-track span")
        .forEach((item) => item.classList.add("cs-chart-visible"));
    });
  }

  function openProjectModal() {
    const modal = document.querySelector("[data-cs-project-modal]");
    if (!modal) {
      navigate("/admin/?open_project=1");
      return;
    }
    modal.hidden = false;
    requestAnimationFrame(() => modal.classList.add("cs-modal-visible"));
    const firstField = modal.querySelector("input:not([type='hidden']), select, textarea");
    if (firstField) firstField.focus();
  }

  function closeProjectModal() {
    const modal = document.querySelector("[data-cs-project-modal]");
    if (!modal) return;
    modal.classList.remove("cs-modal-visible");
    window.setTimeout(() => {
      modal.hidden = true;
    }, 180);
  }

  function showFormErrors(form, errors) {
    let errorBox = form.querySelector("[data-cs-form-errors]");
    if (!errorBox) {
      errorBox = document.createElement("div");
      errorBox.dataset.csFormErrors = "";
      errorBox.className = "cs-form-errors";
      form.prepend(errorBox);
    }
    const messages = [];
    Object.entries(errors).forEach(([field, fieldErrors]) => {
      fieldErrors.forEach((error) => {
        messages.push(`${field}: ${error.message || error}`);
      });
    });
    errorBox.textContent = messages.join(" ");
    errorBox.hidden = false;
  }

  async function submitProjectForm(form) {
    const submitButton = form.querySelector('button[type="submit"]');
    if (submitButton) {
      submitButton.disabled = true;
      submitButton.textContent = "Creating...";
    }
    try {
      const response = await fetch(form.action, {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "X-CSRFToken": getCookie("csrftoken"),
          "X-Requested-With": "XMLHttpRequest",
        },
        body: new FormData(form),
      });
      const data = await response.json();
      if (!response.ok) {
        if (data.errors) showFormErrors(form, data.errors);
        throw new Error(data.error || "The project could not be created.");
      }
      closeProjectModal();
      await navigate("/admin/");
      showToast(`${data.project.name} was created successfully.`);
    } catch (error) {
      showToast(error.message, true);
    } finally {
      if (submitButton) {
        submitButton.disabled = false;
        submitButton.textContent = "Create project";
      }
    }
  }

  async function handleEnquiryAction(button) {
    const action = button.dataset.csEnquiryAction;
    const url = button.dataset.csActionUrl;
    if (!url) return;
    if (action === "create_project") {
      await navigate(url);
      return;
    }
    if (action === "reject" && !window.confirm("Reject this client request?")) return;

    button.disabled = true;
    try {
      const response = await fetch(url, {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "X-CSRFToken": getCookie("csrftoken"),
          "X-Requested-With": "XMLHttpRequest",
        },
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "The request could not be updated.");
      showToast(`Client request ${action === "convert" ? "converted" : data.status.toLowerCase()}.`);
      await navigate(window.location.href, false);
    } catch (error) {
      showToast(error.message, true);
    } finally {
      button.disabled = false;
    }
  }

  function filterRequestRows() {
    const search = document.querySelector("[data-cs-request-search]");
    const filter = document.querySelector("[data-cs-request-filter]");
    if (!search || !filter) return;
    const query = search.value.trim().toLocaleLowerCase();
    const status = filter.value;
    document.querySelectorAll("[data-cs-request-row]").forEach((row) => {
      const matchesText = row.textContent.toLocaleLowerCase().includes(query);
      const matchesStatus = !status || row.dataset.csRequestStatus === status;
      row.hidden = !(matchesText && matchesStatus);
    });
  }

  function initializeDashboardState() {
    animateDashboard();
    filterRequestRows();
    const dashboard = document.querySelector("[data-cs-project-modal-open='true']");
    if (dashboard) openProjectModal();
  }

  async function navigate(url, push = true) {
    const content = document.getElementById("content-start");
    if (!content) {
      window.location.assign(url);
      return;
    }

    content.classList.add("cs-page-loading");
    content.innerHTML =
      '<div class="cs-loading-skeleton" aria-label="Loading dashboard section">' +
      '<span></span><span></span><span></span><span></span>' +
      "</div>";

    try {
      const response = await fetch(url, {
        credentials: "same-origin",
        headers: {
          "X-Requested-With": "XMLHttpRequest",
        },
      });
      if (response.redirected && response.url.includes("/admin/login/")) {
        window.location.assign(response.url);
        return;
      }
      if (!response.ok) throw new Error(`Unable to load this section (${response.status}).`);

      const html = await response.text();
      const parsed = new DOMParser().parseFromString(html, "text/html");
      const fetchedContent = parsed.getElementById("content-start");
      if (!fetchedContent) throw new Error("This section could not be rendered.");

      content.replaceWith(fetchedContent);
      document.title = parsed.title || document.title;
      const finalUrl = response.url || url;
      if (push) {
        history.pushState({ csDashboard: true }, "", finalUrl);
      }
      updateActiveNavigation(finalUrl);
      initializeDashboardState();
      const targetUrl = new URL(finalUrl, window.location.origin);
      if (targetUrl.hash) {
        requestAnimationFrame(() => {
          const target = document.querySelector(targetUrl.hash);
          if (target) target.scrollIntoView({ behavior: reducedMotion ? "auto" : "smooth" });
        });
      }
    } catch (error) {
      showToast(error.message, true);
      window.location.assign(url);
    }
  }

  document.addEventListener("click", (event) => {
    const link = event.target.closest("a[data-cs-spa-link]");
    if (link && !link.target && !link.hasAttribute("download")) {
      event.preventDefault();
      navigate(link.href);
      return;
    }

    const dropdownToggle = event.target.closest("[data-cs-dropdown-toggle]");
    if (dropdownToggle) return;

    const projectOpen = event.target.closest("[data-cs-open-project]");
    if (projectOpen) {
      event.preventDefault();
      openProjectModal();
      return;
    }

    const projectClose = event.target.closest("[data-cs-project-modal-close]");
    if (projectClose) {
      event.preventDefault();
      closeProjectModal();
      return;
    }

    const enquiryAction = event.target.closest("[data-cs-enquiry-action]");
    if (enquiryAction) {
      event.preventDefault();
      handleEnquiryAction(enquiryAction);
      return;
    }

    const projectView = event.target.closest("[data-cs-project-view]");
    if (projectView) {
      event.preventDefault();
      document.querySelectorAll("[data-cs-project-view]").forEach((button) => {
        button.classList.toggle(
          "cs-view-toggle-active",
          button === projectView
        );
      });
      document
        .querySelectorAll("[data-cs-project-view-panel]")
        .forEach((panel) => {
          panel.hidden =
            panel.dataset.csProjectViewPanel !== projectView.dataset.csProjectView;
        });
      return;
    }

    const themeToggle = event.target.closest("[data-cs-theme-toggle]");
    if (themeToggle) {
      event.preventDefault();
      const current = document.documentElement.dataset.theme || "light";
      applyTheme(current === "dark" ? "light" : "dark");
    }
  });

  document.addEventListener("submit", (event) => {
    const projectForm = event.target.closest("[data-cs-project-form]");
    if (projectForm) {
      event.preventDefault();
      submitProjectForm(projectForm);
      return;
    }

    const spaForm = event.target.closest("[data-cs-spa-form], [data-cs-spa-search]");
    if (spaForm) {
      event.preventDefault();
      const url = new URL(spaForm.action || window.location.href, window.location.origin);
      const formData = new FormData(spaForm);
      formData.forEach((value, key) => {
        if (value !== "") url.searchParams.set(key, value);
      });
      navigate(url.toString());
    }
  });

  document.addEventListener("input", (event) => {
    if (event.target.matches("[data-cs-request-search]")) filterRequestRows();
  });
  document.addEventListener("change", (event) => {
    if (event.target.matches("[data-cs-request-filter]")) filterRequestRows();
  });

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      closeProjectModal();
      closeDropdowns();
    }
  });

  window.addEventListener("popstate", () => {
    navigate(window.location.href, false);
  });

  initializeTheme();
  initializeDropdowns();
  initializeSidebarFilter();
  updateClock();
  window.setInterval(updateClock, 60000);
  initializeDashboardState();
});
