// Settings -> Resources: macOS nested virtualization (/dev/kvm, #1437) toggle:
// supported toggle enables Save and sends nested_virtualization, pending restart
// offers Restart VM, unsupported Macs disable the toggle with the reason, env
// override locks the toggle, and Linux/Windows omit the row entirely.
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
const eq = (a, b, what) => { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(`${what}: got ${JSON.stringify(a)}, want ${JSON.stringify(b)}`); };
const res = (extra) => kiri.on({
  type: "resources",
  cpus: 4,
  memory_mib: 8192,
  running_cpus: 4,
  running_memory_mib: 8192,
  awake: true,
  max_cpus: 12,
  max_memory_mib: 32768,
  overridden: false,
  ...extra,
});
const saved = () => {
  const before = sent.length;
  document.getElementById("res-save").click();
  const msg = sent.slice(before).find((m) => m.cmd === "setresources");
  if (!msg) throw new Error("setresources not sent");
  return msg.value;
};

res({
  nested_virtualization: false,
  running_nested_virtualization: false,
  nested_virtualization_supported: true,
});
prefs.tab = "resources";
show("settings");

t("Supported Mac renders the toggle, notes EL2 overhead, and enables Save when switched on", () => {
  const onBtn = document.querySelector('[data-resnested="1"]');
  const offBtn = document.querySelector('[data-resnested="0"]');
  if (!onBtn || !offBtn) throw new Error("missing nested virtualization toggle buttons");
  if (!onBtn.closest(".pref").textContent.includes("EL2")) throw new Error("missing EL2 overhead note");
  eq(onBtn.disabled, false, "On button enabled");
  eq(document.getElementById("res-save").disabled, true, "Save disabled before change");
  if (document.getElementById("res-restart")) throw new Error("no restart button while running matches saved");
  onBtn.click();
  eq(document.getElementById("res-save").disabled, false, "Save enabled after toggling on");
  eq(saved(), { cpus: 4, memory_mib: 8192, nested_virtualization: true }, "setresources payload");
});

t("Saved setting differing from running VM offers Restart VM", () => {
  res({
    nested_virtualization: true,
    running_nested_virtualization: false,
    nested_virtualization_supported: true,
  });
  if (!document.getElementById("res-restart")) throw new Error("missing Restart VM button");
});

t("Unsupported Mac disables the toggle and explains why", () => {
  res({
    nested_virtualization: false,
    running_nested_virtualization: false,
    nested_virtualization_supported: false,
    nested_virtualization_reason: "requires Apple M3 or newer and macOS 15 or newer",
  });
  const onBtn = document.querySelector('[data-resnested="1"]');
  const offBtn = document.querySelector('[data-resnested="0"]');
  eq(onBtn.disabled, true, "On button disabled on unsupported Mac");
  eq(offBtn.disabled, true, "Off button disabled on unsupported Mac");
  const text = onBtn.closest(".pref").textContent;
  if (!text.includes("requires Apple M3 or newer and macOS 15 or newer")) {
    throw new Error("missing unsupported reason in pref text: " + text);
  }
});

t("Environment override locks the toggle and names KIRI_NESTED_VIRTUALIZATION", () => {
  res({
    nested_virtualization: true,
    running_nested_virtualization: true,
    nested_virtualization_supported: true,
    nested_virtualization_env: true,
  });
  const onBtn = document.querySelector('[data-resnested="1"]');
  eq(onBtn.disabled, true, "toggle disabled when env-overridden");
  if (!onBtn.closest(".pref").textContent.includes("KIRI_NESTED_VIRTUALIZATION")) {
    throw new Error("missing env var mention");
  }
});

t("Read-only Linux/Windows status renders row disabled and Save omits nested_virtualization", () => {
  res({
    nested_virtualization: true,
    running_nested_virtualization: true,
    nested_virtualization_supported: true,
    nested_virtualization_readonly: true,
  });
  const onBtn = document.querySelector('[data-resnested="1"]');
  if (!onBtn) throw new Error("read-only nested virtualization row missing");
  eq(onBtn.disabled, true, "read-only toggle disabled");
  if (!onBtn.closest(".pref").textContent.includes("/dev/kvm")) throw new Error("missing /dev/kvm mention");
  const cpus = document.getElementById("res-cpus");
  cpus.value = "6";
  cpus.dispatchEvent(new Event("input", { bubbles: true }));
  eq(saved(), { cpus: 6, memory_mib: 8192 }, "read-only Save omits nested_virtualization");
});

report(R);
