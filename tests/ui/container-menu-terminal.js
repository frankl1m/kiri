// parity: macos windows linux
// window: 760x480
// A running container's ⋯ menu offers "Open in Terminal" in the top Open group,
// separated from Ports…/Rename…/Pause/Resume/[Show in compose file] and from Remove
// with tm-sep lines (option B, #1076/#1264). A line only goes between two
// non-empty groups: never first, never last, never two in a row.
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
const eq = (a, b, m) => { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(m + ": got " + JSON.stringify(a) + " want " + JSON.stringify(b)); };
const menuItems = () => [...document.querySelectorAll(".menu button")].map((b) => [b.textContent, b.className.trim()]);

const now = Math.floor(Date.now() / 1000);
ui.vm = "running";
kiri.on({
  type: "lists",
  containers: [
    { Id: "c-addr", Names: ["/site"], Image: "nginx:alpine", State: "running", Status: "Up 1 hour", Created: now - 70, Ports: [{ IP: "0.0.0.0", PrivatePort: 80, PublicPort: 8080, Type: "tcp" }], Labels: {} },
    { Id: "c-run", Names: ["/web"], Image: "nginx:alpine", State: "running", Status: "Up 1 hour", Created: now - 60, Ports: [], Labels: {} },
    { Id: "c-pause", Names: ["/worker"], Image: "python:3.12", State: "paused", Status: "Up 1 hour (Paused)", Created: now - 50, Ports: [], Labels: {} },
    { Id: "c-stop", Names: ["/db"], Image: "postgres:16", State: "exited", Status: "Exited (0)", Created: now - 40, Ports: [], Labels: {} },
    { Id: "c-cmp-stop", Names: ["/shop-db-1"], Image: "postgres:16", State: "exited", Status: "Exited (0)", Created: now - 30, Ports: [], Labels: { "com.docker.compose.project": "shop", "com.docker.compose.service": "db" } },
  ],
  images: [], volumes: [], networks: [],
});
kiri.on({
  type: "composeprojects",
  logos: {},
  projects: [{ name: "shop", dir: "/w/shop", files: ["/w/shop/compose.yaml"], readable: true, services: [{ name: "db", image: "postgres:16", build: "", ports: [], volumes: [], depends: [], networks: ["default"], kinds: [] }], containers: [{ service: "db", id: "c-cmp-stop", name: "shop-db-1", image: "postgres:16", state: "exited", status: "Exited (0)" }] }],
});
show("containers");

const wantAddr = [
  ["Open http://site.kiri.localhost", ""],
  ["Open in Terminal", ""],
  ["Ports…", "tm-sep"],
  ["Rename…", ""],
  ["Pause", ""],
  ["Remove", "danger tm-sep"],
];
const wantRun = [
  ["Open in Terminal", ""],
  ["Ports…", "tm-sep"],
  ["Rename…", ""],
  ["Pause", ""],
  ["Remove", "danger tm-sep"],
];
const wantPause = [
  ["Ports…", ""],
  ["Rename…", ""],
  ["Resume", ""],
  ["Remove", "danger tm-sep"],
];
const wantStop = [
  ["Ports…", ""],
  ["Rename…", ""],
  ["Remove", "danger tm-sep"],
];

t("running container with web address groups Open items before Ports… and Remove", () => {
  document.querySelector('#content tr[data-key="c-addr"] [data-more]').click();
  eq(menuItems(), wantAddr, "running with address");
  closeMenu();
});

t("running container without web address puts Open in Terminal first and sends terminal command", () => {
  sent.length = 0;
  document.querySelector('#content tr[data-key="c-run"] [data-more]').click();
  eq(menuItems(), wantRun, "running no address");
  const item = [...document.querySelectorAll(".menu button")].find((b) => b.dataset.terminal === "web");
  eq(!!item, true, "item has data-terminal=web");
  item.click();
  eq(sent.filter((m) => m.cmd === "terminal").map((m) => m.name), ["web"], "terminal sent");
  eq(!!document.querySelector(".menu"), false, "menu closed");
});

t("paused and stopped containers omit Open in Terminal and have no leading separator", () => {
  document.querySelector('#content tr[data-key="c-pause"] [data-more]').click();
  eq(menuItems(), wantPause, "paused");
  closeMenu();
  document.querySelector('#content tr[data-key="c-stop"] [data-more]').click();
  eq(menuItems(), wantStop, "stopped");
  closeMenu();
});

t("Compose stopped row without Remove has no trailing separator", () => {
  show("compose");
  document.querySelector('#content tr[data-key="c-cmp-stop"] [data-more]').click();
  eq(menuItems(), [["Ports…", ""], ["Show in compose file", ""]], "compose stopped");
  closeMenu();
  show("containers");
});

t("detail header ⋯ menu matches all four states and opens terminal for running container", () => {
  for (const [id, want] of [["c-addr", wantAddr], ["c-run", wantRun], ["c-pause", wantPause], ["c-stop", wantStop]]) {
    openDetail(id);
    document.querySelector(`.dacts [data-more="${id}"]`).click();
    eq(menuItems(), want, "detail " + id);
    closeMenu();
  }
  openDetail("c-run");
  sent.length = 0;
  document.querySelector('.dacts [data-more="c-run"]').click();
  const item = [...document.querySelectorAll(".menu button")].find((b) => b.dataset.terminal === "web");
  eq(!!item, true, "detail menu has Open in Terminal");
  item.click();
  eq(sent.filter((m) => m.cmd === "terminal").map((m) => m.name), ["web"], "terminal sent from detail");
});

report(R);
