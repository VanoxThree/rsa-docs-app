document.addEventListener("DOMContentLoaded", function () {
  document.querySelectorAll("input[type='file']").forEach(function (input) {
    input.addEventListener("change", function () {
      const helperId = input.getAttribute("data-helper");
      if (!helperId) return;
      const el = document.getElementById(helperId);
      if (!el) return;
      el.textContent = input.files.length > 0 ? "File terpilih: " + input.files[0].name : "";
    });
  });
  document.querySelectorAll("[data-copy-target]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const el = document.getElementById(btn.getAttribute("data-copy-target"));
      if (!el) return;
      navigator.clipboard.writeText(el.textContent.trim()).then(function () {
        const orig = btn.textContent;
        btn.textContent = "Tersalin!";
        setTimeout(function () { btn.textContent = orig; }, 1500);
      });
    });
  });
  document.querySelectorAll("form[data-loading-form]").forEach(function (form) {
    form.addEventListener("submit", function () {
      const btn = form.querySelector("button[type='submit']");
      if (btn) { btn.disabled = true; btn.textContent = btn.getAttribute("data-loading-text") || "Memproses..."; }
    });
  });
});
