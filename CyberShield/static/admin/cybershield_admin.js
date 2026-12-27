"use strict";

document.addEventListener("DOMContentLoaded", function () {
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const sidebar = document.getElementById("nav-sidebar");
  const sidebarFilter = document.getElementById("nav-filter");

  if (sidebar && sidebarFilter) {
    sidebarFilter.addEventListener("input", function () {
      const query = sidebarFilter.value.trim().toLocaleLowerCase();
      sidebar.querySelectorAll(".cs-sidebar-group").forEach(function (group) {
        let visibleLinks = 0;
        group.querySelectorAll("li").forEach(function (item) {
          const matches = item.textContent.toLocaleLowerCase().includes(query);
          item.hidden = !matches;
          if (matches) visibleLinks += 1;
        });
        group.hidden = visibleLinks === 0;
      });
    });
  }

  const clock = document.querySelector("[data-ist-clock]");
  if (clock) {
    const updateClock = function () {
      clock.textContent = new Intl.DateTimeFormat("en-IN", {
        dateStyle: "medium",
        timeStyle: "short",
        timeZone: "Asia/Kolkata",
      }).format(new Date()) + " IST";
      clock.dateTime = new Date().toISOString();
    };
    updateClock();
    window.setInterval(updateClock, 60000);
  }

  const fullscreenButton = document.getElementById("cs-fullscreen-toggle");
  if (fullscreenButton) {
    const updateFullscreenLabel = function () {
      const isFullscreen = Boolean(document.fullscreenElement);
      fullscreenButton.setAttribute(
        "aria-label",
        isFullscreen ? "Exit fullscreen" : "Enter fullscreen"
      );
    };
    const showFullscreenError = function () {
      const message = document.createElement("p");
      message.className = "cs-fullscreen-message";
      message.setAttribute("role", "alert");
      message.textContent = "Fullscreen is unavailable in this browser or window.";
      document.body.appendChild(message);
      window.setTimeout(function () {
        message.remove();
      }, 4500);
    };

    fullscreenButton.addEventListener("click", function () {
      const request = document.fullscreenElement
        ? document.exitFullscreen()
        : document.documentElement.requestFullscreen();
      if (request && typeof request.catch === "function") {
        request.catch(showFullscreenError);
      }
    });
    document.addEventListener("fullscreenchange", updateFullscreenLabel);
  }

  if (reducedMotion) return;

  document.querySelectorAll(".cs-stat strong").forEach(function (counter) {
    const original = counter.textContent.trim();
    if (!/^\d[\d,]*$/.test(original)) return;
    const target = Number(original.replace(/,/g, ""));
    if (!Number.isSafeInteger(target) || target === 0) return;

    const startedAt = performance.now();
    const duration = 520;
    const tick = function (now) {
      const progress = Math.min((now - startedAt) / duration, 1);
      const eased = 1 - Math.pow(1 - progress, 3);
      counter.textContent = Math.round(target * eased).toLocaleString("en-IN");
      if (progress < 1) window.requestAnimationFrame(tick);
    };
    counter.textContent = "0";
    window.requestAnimationFrame(tick);
  });

  document.querySelectorAll(
    ".cs-chart-fill, .cs-bar, .cs-growth-fill, .cs-conversion span"
  ).forEach(function (bar) {
    const width = bar.style.width;
    const height = bar.style.height;
    if (!width && !height) return;
    bar.style.width = "0";
    bar.style.height = "0";
    window.requestAnimationFrame(function () {
      bar.style.width = width;
      bar.style.height = height;
    });
  });
});
