document.addEventListener("DOMContentLoaded", () => {
    const digits = Array.from(document.querySelectorAll("[data-otp-digit]"));
    digits.forEach((input, index) => {
        input.addEventListener("input", () => {
            input.value = input.value.replace(/[^0-9]/g, "").slice(-1);
            if (input.value && digits[index + 1]) digits[index + 1].focus();
        });
        input.addEventListener("keydown", (event) => {
            if (event.key === "Backspace" && !input.value && digits[index - 1]) {
                digits[index - 1].focus();
            }
            if (event.key === "ArrowLeft" && digits[index - 1]) digits[index - 1].focus();
            if (event.key === "ArrowRight" && digits[index + 1]) digits[index + 1].focus();
        });
        input.addEventListener("paste", (event) => {
            const pasted = event.clipboardData?.getData("text") || "";
            const code = pasted.replace(/[^0-9]/g, "").slice(0, digits.length);
            if (!code) return;
            event.preventDefault();
            code.split("").forEach((character, characterIndex) => {
                if (digits[characterIndex]) digits[characterIndex].value = character;
            });
            digits[Math.min(code.length, digits.length) - 1].focus();
        });
    });

    const countdown = (container) => {
        if (!container) return;
        const output = container.querySelector("[data-countdown]");
        if (!output) return;
        let remaining = Number(container.dataset.seconds || 0);
        const update = () => {
            const minutes = Math.floor(remaining / 60);
            const seconds = String(remaining % 60).padStart(2, "0");
            output.textContent = `${minutes}:${seconds}`;
            if (container.matches("[data-resend-timer]")) {
                const resend = document.querySelector("[data-resend-button]");
                if (resend) resend.disabled = remaining > 0;
            }
            if (remaining > 0) remaining -= 1;
            else if (container.id === "otp-expiry") {
                output.textContent = "expired";
            }
        };
        update();
        window.setInterval(update, 1000);
    };
    countdown(document.getElementById("otp-expiry"));
    countdown(document.querySelector("[data-resend-timer]"));

    const newPassword = document.getElementById("id_new_password1");
    const confirmation = document.getElementById("id_new_password2");
    const strength = document.querySelector("[data-password-strength]");
    const fill = document.querySelector("[data-strength-fill]");
    const progress = document.querySelector('[role="progressbar"]');
    const checks = {
        length: (value) => value.length >= 12,
        upper: (value) => /[A-Z]/.test(value),
        lower: (value) => /[a-z]/.test(value),
        number: (value) => /[0-9]/.test(value),
        special: (value) => /[^A-Za-z0-9]/.test(value),
    };
    const updateStrength = () => {
        if (!newPassword || !strength) return;
        const score = Object.entries(checks).reduce((total, [name, check]) => {
            const met = check(newPassword.value);
            document.querySelector(`[data-requirement="${name}"]`)?.classList.toggle("is-met", met);
            return total + Number(met);
        }, 0);
        const percent = score * 20;
        if (fill) fill.style.width = `${percent}%`;
        if (progress) progress.setAttribute("aria-valuenow", String(percent));
        if (newPassword.value) strength.textContent = `${score} of 5 password checks met`;
        if (confirmation) {
            confirmation.setCustomValidity(
                confirmation.value && confirmation.value !== newPassword.value
                    ? "Passwords do not match."
                    : ""
            );
        }
    };
    if (newPassword) newPassword.addEventListener("input", updateStrength);
    if (confirmation) confirmation.addEventListener("input", updateStrength);
    updateStrength();

    document.querySelectorAll("[data-password-toggle]").forEach((button) => {
        button.addEventListener("click", () => {
            const input = document.getElementById(button.dataset.passwordToggle);
            if (!input) return;
            const visible = input.type === "password";
            input.type = visible ? "text" : "password";
            button.classList.toggle("is-visible", visible);
            button.setAttribute("aria-pressed", String(visible));
            button.setAttribute("aria-label", `${visible ? "Hide" : "Show"} password`);
        });
    });

    document.querySelectorAll("[data-recovery-submit]").forEach((form) => {
        form.addEventListener("submit", () => {
            if (!form.checkValidity()) return;
            const button = form.querySelector('button[type="submit"]');
            if (!button) return;
            button.disabled = true;
            button.classList.add("is-loading");
            button.setAttribute("aria-busy", "true");
            const label = button.querySelector("[data-button-label]");
            if (label) label.textContent = "Please wait...";
        });
    });
});
