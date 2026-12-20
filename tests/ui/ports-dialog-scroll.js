// parity: macos windows linux
// window: 760x480
// The Ports dialog stays within the window height and scrolls its port rows
// vertically when a container publishes many ports, keeping the heading and
// Save/Cancel footer reachable (#1494).
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
const ok = (v, m) => { if (!v) throw new Error(m); };
const eq = (a, b, m) => { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(m + ": got " + JSON.stringify(a) + " want " + JSON.stringify(b)); };

const now = Math.floor(Date.now() / 1000);
const manyPorts = Array.from({ length: 24 }, (_, i) => ({
  IP: "0.0.0.0", PublicPort: 8000 + i, PrivatePort: 8000 + i, Type: "tcp",
}));

ui.vm = "running";
kiri.on({
  type: "lists",
  containers: [{
    Id: "many-ports", Names: ["/gateway"], Image: "nginx:alpine", State: "running", Status: "Up 1 hour",
    Created: now - 60, Ports: manyPorts, Labels: {},
  }],
  images: [], volumes: [], networks: [],
});
show("containers");
openPorts("many-ports");

t("dialog stays inside the window and keeps header and footer visible", () => {
  const dlg = $("ports-form");
  const r = dlg.getBoundingClientRect();
  ok(r.top >= 0, `dialog top off-screen: ${r.top}`);
  ok(r.bottom <= window.innerHeight + 1, `dialog bottom off-screen: ${r.bottom} > ${window.innerHeight}`);
  const foot = dlg.querySelector(".row-end").getBoundingClientRect();
  ok(foot.bottom <= window.innerHeight + 1, `footer buttons off-screen: ${foot.bottom} > ${window.innerHeight}`);
});

t("port list scrolls up and down through all rows", () => {
  const list = $("port-list");
  eq(list.querySelectorAll(".port-row").length, 24, "24 port rows rendered");
  ok(list.scrollHeight > list.clientHeight, `list does not overflow (${list.scrollHeight} <= ${list.clientHeight})`);
  eq(getComputedStyle(list).overflowY, "auto", "overflow-y is auto");
  list.scrollTop = list.scrollHeight;
  ok(list.scrollTop > 0, `failed to scroll down (scrollTop=${list.scrollTop})`);
  list.scrollTop = 0;
  eq(list.scrollTop, 0, "scrolled back to top");
});

t("Add port scrolls the new row into view and focuses it", () => {
  $("ports-add").click();
  const list = $("port-list");
  eq(list.querySelectorAll(".port-row").length, 25, "25th row added");
  ok(list.scrollTop > 0, "scrolled to show new row");
  ok(document.activeElement === $("ph-24"), "new host input focused");
});

report(R);
