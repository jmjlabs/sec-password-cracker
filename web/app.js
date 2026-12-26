(function () {
  const badge = document.getElementById("wasmStatus");
  const term = document.getElementById("terminalOut");
  const tierBadge = document.getElementById("tierBadge");
  const candEl = document.getElementById("candInput");
  const iterEl = document.getElementById("iterInput");

  const presets = {
    passphrase: "correct-horse-battery-staple-2026!",
    moderate: "Kochi#Systems26",
    weak: "password1234"
  };

  document.querySelectorAll("[data-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const v = presets[btn.dataset.preset];
      if (!v) return;
      candEl.value = v;
      evaluate();
    });
  });

  iterEl.addEventListener("change", evaluate);
  document.getElementById("evalBtn").addEventListener("click", evaluate);

  function evaluate() {
    if (typeof window.jmjDemoDispatch !== "function") return;
    const res = JSON.parse(window.jmjDemoDispatch(JSON.stringify({
      candidate: candEl.value,
      iterations: iterEl.value
    })));
    tierBadge.textContent = res.tier;
    term.textContent = res.report;
    document.getElementById("mTier").textContent = res.tier;
    document.getElementById("mBits").textContent = res.effective_bits + " b";
    document.getElementById("mRadix").textContent = res.radix;
  }

  try {
    if (typeof main === "function") main([]);
    badge.textContent = "TeaVM Java AOT Active";
    badge.classList.add("ready");
    evaluate();
  } catch (err) {
    badge.textContent = "TeaVM Boot Error";
    term.textContent = "Failed to initialize teavm.js: " + err.message;
  }
})();
