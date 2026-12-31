document.addEventListener("DOMContentLoaded", () => {
    const form = document.querySelector("[data-password-change-form]");
    if (!form) return;

    form.querySelectorAll("[data-password-toggle]").forEach((button) => {
        button.addEventListener("click", () => {
            const input = document.getElementById(button.dataset.passwordToggle);
            if (!input) return;
            const visible = input.type === "password";
            input.type = visible ? "text" : "password";
            button.setAttribute("aria-pressed", String(visible));
            button.setAttribute(
                "aria-label",
                `${visible ? "Hide" : "Show"} ${input.labels[0]?.textContent || "password"}`
            );
            button.classList.toggle("is-visible", visible);
        });
    });

    const password = document.getElementById("id_new_password1");
    const confirmation = document.getElementById("id_new_password2");
    const strength = form.querySelector("[data-password-strength]");
    const fill = form.querySelector("[data-strength-fill]");
    const progress = form.querySelector('[role="progressbar"]');
    const rules = {
        length: (value) => value.length >= Number(form.dataset.minPasswordLength || 12),
        upper: (value) => /[A-Z]/.test(value),
        lower: (value) => /[a-z]/.test(value),
        number: (value) => /[0-9]/.test(value),
        special: (value) => /[^A-Za-z0-9]/.test(value),
    };

    const updateStrength = () => {
        if (!password || !strength) return;
        const score = Object.entries(rules).reduce((total, [name, test]) => {
            const passed = test(password.value);
            form.querySelector(`[data-requirement="${name}"]`)?.classList.toggle("is-met", passed);
            return total + Number(passed);
        }, 0);
        const percent = score * 20;
        if (fill) fill.style.width = `${percent}%`;
        if (progress) progress.setAttribute("aria-valuenow", String(percent));
        strength.textContent = password.value
            ? `${score} of 5 strength checks met`
            : "Enter a new password to check its strength.";
        if (confirmation) {
            confirmation.setCustomValidity(
                confirmation.value && confirmation.value !== password.value
                    ? "Passwords do not match."
                    : ""
            );
        }
    };

    if (password) password.addEventListener("input", updateStrength);
    if (confirmation) confirmation.addEventListener("input", updateStrength);
    updateStrength();

    form.addEventListener("submit", (event) => {
        if (!form.checkValidity()) return;
        const button = form.querySelector('button[type="submit"]');
        if (!button) return;
        button.disabled = true;
        button.setAttribute("aria-busy", "true");
        button.classList.add("is-loading");
        const label = button.querySelector("[data-button-label]");
        if (label) label.textContent = "Updating password...";
        if (!event.defaultPrevented) {
            const loader = document.querySelector(".page-loader");
            if (loader) loader.classList.add("loading");
        }
    });
});
