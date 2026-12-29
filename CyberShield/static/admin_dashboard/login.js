document.addEventListener("DOMContentLoaded", () => {
    const toggle = document.querySelector(".password-toggle");
    const password = document.querySelector("#id_password");
    const form = document.querySelector("#admin-login-form");
    const button = document.querySelector(".login-button");

    if (toggle && password) {
        toggle.addEventListener("click", () => {
            const visible = password.type === "text";
            password.type = visible ? "password" : "text";
            toggle.textContent = visible ? "Show" : "Hide";
            toggle.setAttribute("aria-label", visible ? "Show password" : "Hide password");
            toggle.setAttribute("aria-pressed", String(!visible));
        });
    }
    if (form && button) {
        form.addEventListener("submit", () => {
            button.classList.add("loading");
        });
    }
});
