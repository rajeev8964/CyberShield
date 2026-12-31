(function () {
  "use strict";

  var SESSION_KEY = "cybershield-new-year-2027-shown";
  var DISABLES_AT_UTC = Date.UTC(2027, 0, 7, 18, 30, 0);
  var script = document.currentScript;

  if (!script || Date.now() >= DISABLES_AT_UTC) return;

  try {
    if (window.sessionStorage.getItem(SESSION_KEY) === "1") return;
  } catch (error) {
    // Storage can be blocked by browser privacy settings; the in-page guard still applies.
  }

  var link;

  function afterPageLoad(callback) {
    function schedulePopup() {
      window.setTimeout(callback, 1500);
    }

    if (document.readyState === "complete") {
      schedulePopup();
    } else {
      window.addEventListener("load", schedulePopup, { once: true });
    }
  }

  function showPopup() {
    if (Date.now() >= DISABLES_AT_UTC || document.querySelector(".csy27-overlay")) return;

    var stylesheet = script.getAttribute("data-stylesheet");
    if (!stylesheet) return;
    link = document.createElement("link");
    link.rel = "stylesheet";
    link.href = stylesheet;
    link.onload = renderPopup;
    link.onerror = function () {
      link.remove();
    };
    document.head.appendChild(link);
  }

  function renderPopup() {
    if (Date.now() >= DISABLES_AT_UTC || document.querySelector(".csy27-overlay")) return;

    try {
      window.sessionStorage.setItem(SESSION_KEY, "1");
    } catch (error) {
      // The popup is still limited to one instance in this page when storage is unavailable.
    }

    var overlay = document.createElement("div");
    overlay.className = "csy27-overlay";
    overlay.setAttribute("role", "dialog");
    overlay.setAttribute("aria-modal", "true");
    overlay.setAttribute("aria-labelledby", "csy27-title");
    overlay.setAttribute("aria-describedby", "csy27-message");
    overlay.setAttribute("tabindex", "-1");
    overlay.innerHTML =
      '<section class="csy27-card">' +
        '<canvas class="csy27-sky" aria-hidden="true"></canvas>' +
        '<span class="csy27-burst csy27-burst-one" aria-hidden="true"></span>' +
        '<span class="csy27-burst csy27-burst-two" aria-hidden="true"></span>' +
        '<button class="csy27-close" type="button" aria-label="Close New Year message">&times;</button>' +
        '<div class="csy27-brand">' +
          '<svg class="csy27-shield" viewBox="0 0 44 50" aria-hidden="true">' +
            '<path d="M22 2 40 9v14c0 12-7.5 20-18 25C11.5 43 4 35 4 23V9z" fill="#0b2541" stroke="#61d6ff" stroke-width="2"/>' +
            '<path d="m22 11 11 4v8c0 7-4.3 12.2-11 16-6.7-3.8-11-9-11-16v-8z" fill="none" stroke="#d7efff" stroke-opacity=".7"/>' +
            '<path d="m15 25 4.5 4.5L29 19" fill="none" stroke="#e9c873" stroke-linecap="round" stroke-linejoin="round" stroke-width="2.5"/>' +
          "</svg>" +
          "<span>Cyber Shield</span>" +
        "</div>" +
        '<p class="csy27-eyebrow">A new chapter begins</p>' +
        '<h1 class="csy27-title" id="csy27-title">Happy New Year</h1>' +
        '<span class="csy27-year" aria-label="2027">2027</span>' +
        '<p class="csy27-message" id="csy27-message">May the year ahead bring you bold ideas, lasting success, and a safer digital future.</p>' +
        '<button class="csy27-explore" type="button">Explore Website</button>' +
      "</section>";

    var closeButton = overlay.querySelector(".csy27-close");
    var exploreButton = overlay.querySelector(".csy27-explore");
    var canvas = overlay.querySelector(".csy27-sky");
    var animationFrame = 0;
    var timeoutId = 0;
    var closed = false;
    var previouslyFocused = document.activeElement;
    var fireworks = [];
    var particles = [];
    var lastBurst = 0;
    var context = canvas.getContext("2d");
    var reducedMotion = window.matchMedia &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    document.body.appendChild(overlay);
    window.requestAnimationFrame(function () {
      overlay.classList.add("csy27-visible");
      closeButton.focus();
    });

    function resizeCanvas() {
      var ratio = Math.min(window.devicePixelRatio || 1, 1.5);
      var bounds = canvas.getBoundingClientRect();
      canvas.width = Math.floor(bounds.width * ratio);
      canvas.height = Math.floor(bounds.height * ratio);
      if (context) context.setTransform(ratio, 0, 0, ratio, 0, 0);
    }

    function launchFirework(width, height) {
      var leftSide = Math.random() < 0.5;
      var x = width * (leftSide ? 0.08 + Math.random() * 0.13 : 0.79 + Math.random() * 0.13);
      var y = height * (0.18 + Math.random() * 0.62);
      var colors = ["#f5d276", "#d9ae55", "#9fe4ff", "#6dbaff"];
      var color = colors[Math.floor(Math.random() * colors.length)];
      var count = 22 + Math.floor(Math.random() * 17);
      for (var i = 0; i < count; i += 1) {
        var angle = (Math.PI * 2 * i) / count;
        var speed = 0.7 + Math.random() * 2.1;
        fireworks.push({
          x: x,
          y: y,
          vx: Math.cos(angle) * speed,
          vy: Math.sin(angle) * speed,
          life: 42 + Math.random() * 24,
          color: color,
          size: 1 + Math.random() * 1.5
        });
      }
    }

    function animate(now) {
      if (closed || !context) return;
      var width = canvas.clientWidth;
      var height = canvas.clientHeight;
      context.clearRect(0, 0, width, height);

      if (now - lastBurst > 1100) {
        launchFirework(width, height);
        lastBurst = now;
      }

      for (var p = fireworks.length - 1; p >= 0; p -= 1) {
        var spark = fireworks[p];
        var previousX = spark.x;
        var previousY = spark.y;
        spark.x += spark.vx;
        spark.y += spark.vy;
        spark.vy += 0.012;
        spark.life -= 1;
        context.globalAlpha = Math.max(0, spark.life / 70);
        context.fillStyle = spark.color;
        context.shadowBlur = 7;
        context.shadowColor = spark.color;
        context.strokeStyle = spark.color;
        context.lineWidth = 1.2;
        context.beginPath();
        context.moveTo(previousX, previousY);
        context.lineTo(spark.x, spark.y);
        context.stroke();
        context.beginPath();
        context.arc(spark.x, spark.y, spark.size, 0, Math.PI * 2);
        context.fill();
        if (spark.life <= 0) fireworks.splice(p, 1);
      }
      context.shadowBlur = 0;

      if (particles.length < 26 && Math.random() < 0.16) {
        particles.push({
          x: Math.random() * width,
          y: height + 5,
          speed: 0.2 + Math.random() * 0.45,
          drift: (Math.random() - 0.5) * 0.35,
          size: 0.5 + Math.random() * 1.1,
          alpha: 0.2 + Math.random() * 0.45,
          gold: Math.random() < 0.68
        });
      }
      for (var n = particles.length - 1; n >= 0; n -= 1) {
        var mote = particles[n];
        mote.y -= mote.speed;
        mote.x += mote.drift;
        context.globalAlpha = mote.alpha * Math.max(0, 1 - (height - mote.y) / height);
        context.fillStyle = mote.gold ? "#f0d28b" : "#b9e8ff";
        if (mote.gold) {
          context.save();
          context.translate(mote.x, mote.y);
          context.rotate((now / 420) + mote.drift);
          context.fillRect(-mote.size / 2, -mote.size, mote.size, mote.size * 2);
          context.restore();
        } else {
          context.beginPath();
          context.arc(mote.x, mote.y, mote.size, 0, Math.PI * 2);
          context.fill();
        }
        if (mote.y < -10) particles.splice(n, 1);
      }
      context.globalAlpha = 1;
      animationFrame = window.requestAnimationFrame(animate);
    }

    function closePopup() {
      if (closed) return;
      closed = true;
      overlay.classList.remove("csy27-visible");
      window.removeEventListener("resize", resizeCanvas);
      document.removeEventListener("keydown", handleKeydown);
      window.cancelAnimationFrame(animationFrame);
      window.clearTimeout(timeoutId);
      timeoutId = window.setTimeout(function () {
        overlay.remove();
        link.remove();
        if (previouslyFocused && typeof previouslyFocused.focus === "function") {
          previouslyFocused.focus();
        }
      }, 540);
    }

    function handleKeydown(event) {
      if (event.key === "Escape") closePopup();
      if (event.key === "Tab") {
        if (event.shiftKey && document.activeElement === closeButton) {
          event.preventDefault();
          exploreButton.focus();
        } else if (!event.shiftKey && document.activeElement === exploreButton) {
          event.preventDefault();
          closeButton.focus();
        }
      }
    }

    closeButton.addEventListener("click", closePopup);
    exploreButton.addEventListener("click", closePopup);
    overlay.addEventListener("click", function (event) {
      if (event.target === overlay) closePopup();
    });
    document.addEventListener("keydown", handleKeydown);

    if (context) {
      resizeCanvas();
      if (!reducedMotion) {
        launchFirework(canvas.clientWidth, canvas.clientHeight);
        animationFrame = window.requestAnimationFrame(animate);
      }
      window.addEventListener("resize", resizeCanvas);
    }
  }

  afterPageLoad(showPopup);
}());
