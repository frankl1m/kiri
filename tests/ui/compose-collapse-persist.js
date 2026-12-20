// parity: macos windows linux
// window: 1200x700
// Compose project collapse/expand state persists via `prefs.composeCollapsed`
// across restarts (#1457). Saved names restore before project lists arrive,
// exclude image (`img:`) and namespace (`ns:`) fold keys, and survive later
// unrelated preference refreshes.
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
const eq = (a, b, m) => { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(m + ": got " + JSON.stringify(a) + " want " + JSON.stringify(b)); };

const now = Math.floor(Date.now() / 1000);
const C = (id, project, service) => ({
  Id: id, Names: [`/${project}-${service}-1`], Image: `${service}:dev`, State: "running", Status: "Up 1 hour",
  Created: now - 300, Ports: [], Labels: { "com.docker.compose.project": project, "com.docker.compose.service": service },
});
const svc = (name) => ({ name, image: name + ":dev", build: "", ports: [], volumes: [], depends: [], networks: ["default"], kinds: [] });
const ctrs = [C("b1", "blog", "app"), C("s1", "shop", "api")];
const mem = (p) => ctrs.filter((c) => c.Labels["com.docker.compose.project"] === p).map((c) => ({
  service: c.Labels["com.docker.compose.service"], id: c.Id, name: c.Names[0].slice(1), image: c.Image, state: c.State, status: c.Status,
}));

// Reset prefsIn so we test the first startup `prefs` event arriving BEFORE project data.
prefsIn = false;
ui.vm = "running";
kiri.on({
  type: "prefs",
  prefs: { composeCollapsed: ["blog", "", 42, null, "img:nginx", "ns:default"] },
});

kiri.on({
  type: "lists",
  containers: ctrs,
  images: [
    { Id: "sha256:" + "1".repeat(64), RepoTags: ["nginx:1"], Size: 10_000_000, Created: now - 100, Pulled: now - 10 },
    { Id: "sha256:" + "2".repeat(64), RepoTags: ["nginx:2"], Size: 10_000_000, Created: now - 100, Pulled: now - 10 },
  ],
  volumes: [],
  networks: [],
});
kiri.on({
  type: "composeprojects",
  logos: {},
  projects: [
    { name: "blog", dir: "/w/blog", files: ["/w/blog/compose.yaml"], readable: true, services: [svc("app")], containers: mem("blog") },
    { name: "shop", dir: "/w/shop", files: ["/w/shop/compose.yaml"], readable: true, services: [svc("api")], containers: mem("shop") },
    { name: "empty", dir: "/w/empty", files: ["/w/empty/compose.yaml"], readable: true, fresh: true, services: [svc("web")], containers: [] },
  ],
});

const grp = (p) => document.querySelector(`#content tr.group[data-group="${CSS.escape(p)}"]`);
const members = (p) => [...document.querySelectorAll("#content tr.member")].filter((r) => {
  let g = r.previousElementSibling;
  while (g && !g.matches(".group")) g = g.previousElementSibling;
  return g?.dataset.group === p;
}).length;
const composePrefCalls = () => sent.filter((m) => m.type === "setpref" && m.name === "composeCollapsed");

t("first prefs event restores valid Compose collapsed projects before lists arrive and ignores non-compose keys", () => {
  show("compose");
  eq(grp("blog").getAttribute("aria-expanded"), "false", "blog restored collapsed");
  eq(members("blog"), 0, "blog members hidden");
  eq(grp("shop").getAttribute("aria-expanded"), "true", "shop remains expanded");
  eq(members("shop"), 1, "shop members visible");
  eq(ui.collapsed.has("img:nginx"), false, "img: key excluded from restore");
  eq(ui.collapsed.has("ns:default"), false, "ns: key excluded from restore");
  eq(ui.collapsed.has("ns:kube-system"), true, "default kube-system collapse preserved");
});

t("toggling Compose projects persists filtered list and expanding all saves []", () => {
  show("compose");
  sent.length = 0;
  // Collapse a second project (including an empty/fresh project).
  grp("empty").click();
  eq(grp("empty").getAttribute("aria-expanded"), "false", "empty collapsed");
  eq(composePrefCalls().map((m) => m.value), [["blog", "empty"]], "saved both collapsed projects without ns:kube-system");

  // Unrelated prefs refresh must not clobber current in-session collapsed state.
  kiri.on({ type: "prefs", prefs: { theme: "dark", composeCollapsed: ["shop"] } });
  eq(grp("blog").getAttribute("aria-expanded"), "false", "blog stays collapsed after prefs refresh");
  eq(grp("shop").getAttribute("aria-expanded"), "true", "shop stays expanded after prefs refresh");

  // Expand both back to empty array [].
  sent.length = 0;
  grp("blog").click();
  grp("empty").click();
  eq(composePrefCalls().map((m) => m.value), [["empty"], []], "expanding last collapsed project saves []");
});

t("collapsing Images or Pods groups does not save composeCollapsed", () => {
  sent.length = 0;
  show("images");
  document.querySelector('#content tr.group[data-group="img:nginx"]').click();
  eq(ui.collapsed.has("img:nginx"), true, "image group collapsed");
  eq(composePrefCalls().length, 0, "images collapse does not send composeCollapsed");

  kiri.on({
    type: "k8s", state: "running", ready: true, services: [], context: "kiri",
    pods: [{ ns: "default", name: "web-1", ip: "10.42.0.9", labels: {}, status: "Running", phase: "Running", ready: "1/1", allReady: true, restarts: 0, created: "2026-10-28T00:00:00Z", containers: [{ name: "c", image: "nginx", ready: true, restarts: 0, state: "running", ports: [] }] }],
  });
  show("pods");
  document.querySelector('#content tr.group[data-group="ns:default"]').click();
  eq(ui.collapsed.has("ns:default"), true, "namespace collapsed");
  eq(composePrefCalls().length, 0, "pods collapse does not send composeCollapsed");

  // Now toggle a Compose project and verify img:/ns: keys still do not leak into composeCollapsed.
  show("compose");
  grp("shop").click();
  eq(composePrefCalls().map((m) => m.value), [["shop"]], "composeCollapsed excludes img: and ns: keys");
});

report(R);
