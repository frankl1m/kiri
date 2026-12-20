// parity: macos windows linux
// Settings -> Network -> Container addresses: the pool new networks take their
// subnets from, on every system. The line under it checks it as it's typed:
// red for a range Kiri can't use, amber when it overlaps one of this
// computer's networks, green with the room it has. Back to the default is a
// link; Save sends the pool with the proxy settings, and a red one can't be saved.
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
const eq = (a, b, m) => { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(m + ": got " + JSON.stringify(a) + " want " + JSON.stringify(b)); };
const proxyEvent = (pool = "172.16.0.0/12", bridge = "172.17.0.0/16") => ({ type: "proxy",
  settings: { mode: "system", http: "", https: "", no_proxy: "", containers: false },
  effective: { http: null, https: null, no_proxy: [], pac: false },
  pool: { pool, default: "172.16.0.0/12", bridge, host: [{ name: "VPN (utun4)", net: "172.20.0.0/16" }, { name: "Wi-Fi (en0)", net: "192.168.1.0/24" }] } });
const network = () => { prefs.tab = "network"; show("settings"); };
const field = () => document.getElementById("px-pool");
const hint = () => document.getElementById("pool-hint");
const save = () => document.querySelector("#content [data-savepx]");
const put = (v) => { const f = field(); f.value = v; f.dispatchEvent(new Event("input", { bubbles: true })); };
const items = [];

kiri.on(proxyEvent());
network();
for (const r of document.querySelectorAll("#content .pref .t")) items.push(`network row ${r.textContent.trim()}`);
if (field()) items.push("network container addresses field");

t("the row shows the pool in a mono field after Pass to containers", () => {
  const rows = [...document.querySelectorAll("#content .pref .t")].map((r) => r.textContent.trim());
  eq(rows.slice(-2), ["Pass to containers", "Container addresses"], "rows");
  eq(field().value, "172.16.0.0/12", "value");
  if (!/IP range for new container networks/.test(document.querySelector("#content .pane").textContent)) throw new Error("no description");
  if (!/VPNs need no extra setup/.test(document.querySelector("#content .res-foot").textContent)) throw new Error("footer: " + document.querySelector("#content .res-foot").textContent);
});
t("the default that overlaps a VPN is amber and names it, with no reset link", () => {
  eq(hint().className, "pool-hint warn", "class");
  if (!hint().textContent.includes("Overlaps VPN (utun4) (172.20.0.0/16). New networks will skip those addresses.")) throw new Error(hint().textContent);
  if (hint().querySelector("[data-poolreset]")) throw new Error("reset link on the default");
  if (save().disabled) throw new Error("Save blocked on amber");
});
t("a free range is green, with the room it has and a reset link", () => {
  put("10.200.0.0/16");
  eq(hint().className, "pool-hint ok", "class");
  if (!hint().textContent.includes("No conflicts with your local networks. Up to 256 /24 networks.")) throw new Error(hint().textContent);
  if (!hint().textContent.includes("Existing networks keep their addresses.")) throw new Error("no note on existing networks");
  if (!hint().textContent.includes("The default network moves on next restart.")) throw new Error("no note on the default bridge");
  if (!hint().querySelector("[data-poolreset]")) throw new Error("no reset link");
  eq(hint().querySelector("[data-poolreset]").textContent.trim(), "Reset to 172.16.0.0/12", "reset label");
  put("10.0.0.0/8");
  if (!hint().textContent.includes("Up to 256 /16 networks.")) throw new Error(hint().textContent);
  put("192.168.5.0/24");
  if (!hint().textContent.includes("Up to 1 /24 network.")) throw new Error(hint().textContent);
});
t("a range over Wi-Fi is amber", () => {
  put("192.168.0.0/16");
  eq(hint().className, "pool-hint warn", "class");
  if (!hint().textContent.includes("Overlaps Wi-Fi (en0) (192.168.1.0/24). New networks will skip those addresses.")) throw new Error(hint().textContent);
});
t("a range Kiri can't use is red and blocks Save", () => {
  for (const bad of ["10.200.0.0", "10.200.0.0/25", "10.0.0.0/7", "300.1.0.0/16", "010.200.0.0/16", "10.200.0.0/08", "nonsense"]) {
    put(bad);
    eq(hint().className, "pool-hint err", bad);
    if (!hint().textContent.includes("Enter a CIDR range from /8 to /24, such as 10.200.0.0/16.")) throw new Error(bad + ": " + hint().textContent);
    if (!field().classList.contains("bad")) throw new Error(bad + ": field not marked");
    if (!save().disabled) throw new Error(bad + ": Save enabled");
  }
  put("8.8.0.0/16");
  eq(hint().className, "pool-hint err", "public range");
  if (!hint().textContent.includes("Must be a private range (10.0.0.0/8, 172.16.0.0/12, or 192.168.0.0/16).")) throw new Error(hint().textContent);
  sent.length = 0;
  save().click();
  document.dispatchEvent(new MouseEvent("click", { bubbles: true }));
  eq(sent.filter((m) => m.type === "setproxy").length, 0, "setproxy sent");
});
t("Back to the default puts it back", () => {
  put("10.200.0.0/16");
  hint().querySelector("[data-poolreset]").click();
  eq(field().value, "172.16.0.0/12", "value");
  eq(ui.pxDraft.pool, "172.16.0.0/12", "draft");
  eq(hint().className, "pool-hint warn", "class");
  if (hint().querySelector("[data-poolreset]")) throw new Error("reset link still there");
});
t("host IP in the same range normalizes for notes and Reset link", () => {
  put("172.16.0.1/12");
  eq(hint().className, "pool-hint warn", "class");
  if (/Existing networks keep their addresses/.test(hint().textContent)) throw new Error("false existing-networks note: " + hint().textContent);
  if (hint().querySelector("[data-poolreset]")) throw new Error("false reset link on normalized default");
});
t("late proxy refresh preserves an edited pool and proxy-only Save omits pool", () => {
  put("10.200.0.0/16");
  kiri.on(proxyEvent());
  eq(field().value, "10.200.0.0/16", "dirty pool kept after refresh");
  // Saving after a clean proxy event without touching pool omits `pool` so CLI changes aren't overwritten.
  ui.pxPoolDirty = false;
  kiri.on(proxyEvent());
  sent.length = 0;
  save().click();
  const m = sent.find((x) => x.type === "setproxy");
  if (!m || "pool" in m.value) throw new Error("proxy-only save sent pool: " + JSON.stringify(m));
  ui.pxSaving = false;
});
t("Save sends the pool with the proxy settings", () => {
  put("10.200.0.0/16");
  if (save().disabled) throw new Error("Save blocked");
  sent.length = 0;
  save().click();
  const m = sent.find((x) => x.type === "setproxy");
  if (!m) throw new Error("sent " + JSON.stringify(sent));
  eq([m.value.pool, m.value.mode], ["10.200.0.0/16", "system"], "value");
});
t("once saved and the bridge has moved, no notes and the reset link stays", () => {
  kiri.on(proxyEvent("10.200.0.0/16", "10.200.0.0/24"));
  network();
  eq(field().value, "10.200.0.0/16", "value");
  eq(hint().className, "pool-hint ok", "class");
  if (/keep their addresses|next restart/.test(hint().textContent)) throw new Error(hint().textContent);
  if (!hint().querySelector("[data-poolreset]")) throw new Error("no reset link");
});
t("an engine without the setting shows no row", () => {
  const e = proxyEvent(); delete e.pool;
  kiri.on(e);
  network();
  if (field()) throw new Error("row shown");
  sent.length = 0;
  save().click();
  const m = sent.find((x) => x.type === "setproxy");
  if (!m || "pool" in m.value) throw new Error("sent " + JSON.stringify(sent));
});
report([...R, ...items.map((x) => "ITEM " + x)]);
