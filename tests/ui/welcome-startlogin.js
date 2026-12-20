// parity: macos windows linux
// The welcome dialog (#1055): "Start Kiri at sign-in" is offered on macOS,
// Windows, and Linux alike (Off by default until chosen); toggling saves
// startAtLogin, and Continue closes the dialog without losing the choice.
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
const dlg = () => document.querySelector('[aria-labelledby="welcome-title"]');
const seg = (v) => dlg()?.querySelector(`[data-startlogin="${v}"]`);
const items = [];
const logins = () => sent.filter((m) => m.type === "setpref" && m.name === "startAtLogin");

kiri.on({ type: "welcome" });
if (seg(0)) items.push("welcome start at sign-in");
t("the welcome offers Start Kiri at sign-in, Off by default until chosen", () => {
  if (!dlg()) throw new Error("no welcome");
  if (!dlg().textContent.includes("Start Kiri at sign-in") || !dlg().textContent.includes("Start Kiri in the background when you sign in.")) throw new Error(dlg().textContent);
  if (seg(0)?.getAttribute("aria-pressed") !== "true" || seg(1)?.getAttribute("aria-pressed") !== "false") throw new Error("not Off by default");
  if (seg(1).textContent !== "On" || seg(0).textContent !== "Off") throw new Error("labels");
});
t("On is saved as startAtLogin true and shows pressed", () => {
  seg(1).click();
  if (logins().at(-1)?.value !== true) throw new Error(JSON.stringify(sent.at(-1)));
  if (seg(1).getAttribute("aria-pressed") !== "true" || seg(0).getAttribute("aria-pressed") !== "false") throw new Error("not shown");
});
t("Off again is saved as false", () => {
  seg(0).click();
  if (logins().at(-1)?.value !== false || seg(0).getAttribute("aria-pressed") !== "true") throw new Error("not saved");
});
t("the dialog stays open while choosing, and Continue closes it", () => {
  if (!dlg()) throw new Error("closed early");
  document.getElementById("welcome-go").click();
  if (dlg()) throw new Error("still open");
  if (logins().at(-1)?.value !== false) throw new Error("the Off was lost");
});
t("each click sends exactly one setpref", () => {
  kiri.on({ type: "prefs", prefs: { startAtLogin: true } });
  kiri.on({ type: "welcome" });
  if (seg(1)?.getAttribute("aria-pressed") !== "true") throw new Error("On from host not pressed");
  for (const v of [0, 1, 1, 0]) {
    const before = logins().length;
    seg(v).click();
    if (logins().length !== before + 1) throw new Error(`click ${v}: ${logins().length - before} setpref messages`);
    if (logins().at(-1).value !== (v === 1)) throw new Error("wrong value: " + JSON.stringify(logins().at(-1)));
  }
  document.getElementById("welcome-go").click();
});
t("a startAtLogin false from the host shows Off pressed when the welcome opens", () => {
  kiri.on({ type: "prefs", prefs: { startAtLogin: false } });
  kiri.on({ type: "welcome" });
  if (!dlg()) throw new Error("no welcome");
  if (seg(0)?.getAttribute("aria-pressed") !== "true" || seg(1)?.getAttribute("aria-pressed") !== "false") throw new Error("Off not pressed");
  document.getElementById("welcome-go").click();
});

report([...R, ...items.map((x) => "ITEM " + x)]);
