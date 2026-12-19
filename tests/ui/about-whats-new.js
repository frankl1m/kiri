// parity: macos windows linux
// window: 1100x760
// Settings -> About shows the What's new button for an available update, and
// shows the What's new release-notes card only after clicking What's new.
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
const eq = (a, b, m) => { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(m + ": got " + JSON.stringify(a) + " want " + JSON.stringify(b)); };

kiri.on({ type: "about", app: "0.3.2", engine: "0.3.2", host: "arm64", data: "/tmp/kiri" });
kiri.on({ type: "updatestate", current: "0.3.2", state: "available", latest: "0.3.3" });
kiri.on({
  type: "update",
  current: "0.3.2",
  manual: true,
  release: {
    version: "0.3.3",
    notes: "## New\n- Faster image grouping\n## Fixed\n- Cleaner About update row",
    notes_url: "https://runkiri.com/releases/0.3.3",
  },
});

prefs.tab = "about";
show("settings");

t("Settings -> About hides release notes until What's new is clicked", () => {
  const row = document.querySelector("#content .updrow");
  if (!row) throw new Error("missing .updrow in Settings -> About");
  const btn = row.querySelector('[data-upd="notes"]');
  if (!btn) throw new Error("missing What's new button in Settings -> About");
  eq(document.querySelector("#content .updnotes"), null, "no inline .updnotes card before click");
  eq(document.querySelector(".scrim .wn-dialog"), null, "no What's new modal before click");
  eq(document.querySelector("#content").textContent.includes("Faster image grouping"), false, "release notes body not rendered inline");
});

t("Clicking What's new opens the What's new card and closing removes it", () => {
  const btn = document.querySelector('#content .updrow [data-upd="notes"]');
  btn.click();
  const dlg = document.querySelector(".scrim .wn-dialog");
  if (!dlg) throw new Error("What's new modal did not open on click");
  eq(dlg.textContent.includes("What's new in Kiri 0.3.3"), true, "modal heading shows release version");
  eq(dlg.textContent.includes("Faster image grouping"), true, "modal shows release notes");
  dlg.querySelector('[data-wn="close"]').click();
  eq(document.querySelector(".scrim .wn-dialog"), null, "modal closed after clicking close");
});

report(R);
