// parity: macos windows linux
// On Linux WebKitGTK, `ui-monospace` is not a recognized Fontconfig generic
// family and can resolve to a proportional sans-serif font, breaking terminal
// column alignment. Linux must use `monospace` directly while macOS/Windows
// keep their system monospace stack.
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
const eq = (a, b, m) => { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(m + ": got " + JSON.stringify(a) + " want " + JSON.stringify(b)); };

const monoVar = () => document.documentElement.style.getPropertyValue("--mono-font").trim();

t("default System Mono uses monospace on Linux without ui-monospace", () => {
  prefs.mono = "System Mono";
  applyPrefs();
  const v = monoVar();
  if (window.KIRI_OS === "linux") {
    eq(v, "monospace", "Linux default --mono-font");
    eq(htFont(), "monospace", "Linux host terminal default font");
  } else {
    eq(v, 'ui-monospace, "SF Mono", Menlo, monospace', "non-Linux default --mono-font");
  }
});

t("custom monospace font falls back to monospace without ui-monospace on Linux", () => {
  prefs.mono = "JetBrains Mono";
  applyPrefs();
  const v = monoVar();
  if (window.KIRI_OS === "linux") {
    eq(v, '"JetBrains Mono", monospace', "Linux custom --mono-font");
  } else {
    eq(v, '"JetBrains Mono", ui-monospace, "SF Mono", Menlo, monospace', "non-Linux custom --mono-font");
  }
  prefs.mono = "System Mono";
  applyPrefs();
});

report(R);
