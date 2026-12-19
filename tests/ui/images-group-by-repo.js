// parity: macos windows linux
// window: 1100x600
// Images sharing a repository name are grouped into collapsible/expandable rows
// in the Images list (#1330). Single-tag repositories and untagged images stay
// as flat rows.
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
const eq = (a, b, m) => { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(m + ": got " + JSON.stringify(a) + " want " + JSON.stringify(b)); };

const realDateNow = Date.now;
const fakeNow = 1_800_000_000_000;
const now = Math.floor(fakeNow / 1000);
const grp = () => document.querySelector('#content tr.group[data-group="img:nginx"]');
const members = () => [...document.querySelectorAll("#content tr.row.member")];
Date.now = () => fakeNow;
try {
ui.vm = "running";
kiri.on({
  type: "lists",
  containers: [
    { Id: "c1", Names: ["/web-1"], Image: "nginx:alpine", ImageID: "sha256:" + "1".repeat(64), State: "running", Status: "Up 1 hour", Created: now - 100, Ports: [], Labels: {} },
    { Id: "c2", Names: ["/web-2"], Image: "nginx:latest", ImageID: "sha256:" + "2".repeat(64), State: "exited", Status: "Exited (0)", Created: now - 200, Ports: [], Labels: {} },
  ],
  images: [
    { Id: "sha256:" + "1".repeat(64), RepoTags: ["nginx:alpine"], Size: 40_000_000, Created: now - 300, Pulled: now - 600 },
    { Id: "sha256:" + "1".repeat(64), RepoTags: ["nginx:1.27-alpine"], Size: 40_000_000, Created: now - 300, Pulled: now - 1200 },
    { Id: "sha256:" + "2".repeat(64), RepoTags: ["nginx:latest"], Size: 180_000_000, Created: now - 600, Pulled: now - 1800 },
    { Id: "sha256:" + "3".repeat(64), RepoTags: ["redis:7"], Size: 110_000_000, Created: now - 900, Pulled: now - 2400 },
    { Id: "sha256:" + "4".repeat(64), RepoTags: ["<none>:<none>"], Size: 15_000_000, Created: now - 1200, Pulled: now - 3000 },
    { Id: "sha256:" + "5".repeat(64), RepoTags: [], Size: 10_000_000, Created: now - 1300, Pulled: now - 3600 },
  ],
  volumes: [],
  networks: [],
});
show("images");

t("multi-tag repository renders collapsible group row with deduplicated total size", () => {
  eq(!!grp(), true, "nginx group row exists");
  eq(grp().getAttribute("aria-expanded"), "true", "expanded by default");
  eq(grp().querySelector(".col-tag").textContent.trim(), "3 images", "image count");
  eq(grp().querySelector(".r.num").textContent.trim(), size(220_000_000), "deduplicated size");
  eq(grp().querySelectorAll(".cube").length, 2, "group header shows combined used-by containers");
  eq(grp().querySelector(".col-created").textContent.trim(), shortAgo(now - 300), "group header shows latest compact Created");
  eq(grp().cells[7].textContent.trim(), shortAgo(now - 600), "group header shows latest compact Pulled");
  eq(grp().querySelector(".col-created").textContent.includes("ago"), false, "Created omits ago");
  eq(grp().cells[7].textContent.includes("ago"), false, "Pulled omits ago");
  eq(members().map((r) => r.dataset.key), ["nginx:alpine", "nginx:1.27-alpine", "nginx:latest"], "member rows");
  eq(members().at(-1).querySelector(".tree").classList.contains("last"), true, "last member has tree.last");
});

t("single-tag repo and untagged images stay flat without a group row", () => {
  eq(!!document.querySelector('#content tr.group[data-group="img:redis"]'), false, "no redis group");
  eq(!!document.querySelector('#content tr[data-key="redis:7"]:not(.member)'), true, "redis flat");
  eq(!!document.querySelector(`#content tr[data-key="${"4".repeat(12)}"]:not(.member)`), true, "first untagged flat");
  eq(!!document.querySelector(`#content tr[data-key="${"5".repeat(12)}"]:not(.member)`), true, "second untagged flat");
});

} finally {
  Date.now = realDateNow;
}

t("clicking group header collapses and re-expands member rows", () => {
  grp().click();
  eq(grp().getAttribute("aria-expanded"), "false", "collapsed");
  eq(members().length, 0, "member rows hidden");
  eq(!!document.querySelector('#content tr[data-key="redis:7"]'), true, "other rows remain");

  grp().click();
  eq(grp().getAttribute("aria-expanded"), "true", "re-expanded");
  eq(members().length, 3, "member rows restored");
});

t("active filter auto-expands a collapsed group when a tag matches", () => {
  grp().click();
  eq(members().length, 0, "collapsed before filter");
  ui.filter = "nginx";
  render();
  eq(members().length, 3, "expanded while filtered");
  ui.filter = "";
  render();
  eq(members().length, 0, "returns to collapsed after clearing filter");
});

t("sorting by Size and Used by orders repository groups by their aggregated values", () => {
  kiri.on({
    type: "lists",
    containers: [
      { Id: "ca1", Names: ["/a1"], Image: "app:v1", ImageID: "sha256:" + "a".repeat(64), State: "running", Status: "Up", Created: now - 10, Ports: [], Labels: {} },
      { Id: "ca2", Names: ["/a2"], Image: "app:v2", ImageID: "sha256:" + "b".repeat(64), State: "running", Status: "Up", Created: now - 20, Ports: [], Labels: {} },
      { Id: "cb1", Names: ["/b1"], Image: "big:1", ImageID: "sha256:" + "c".repeat(64), State: "running", Status: "Up", Created: now - 30, Ports: [], Labels: {} },
    ],
    images: [
      { Id: "sha256:" + "a".repeat(64), RepoTags: ["app:v1"], Size: 100_000_000, Created: now - 500, Pulled: now - 50 },
      { Id: "sha256:" + "b".repeat(64), RepoTags: ["app:v2"], Size: 100_000_000, Created: now - 400, Pulled: now - 40 },
      { Id: "sha256:" + "c".repeat(64), RepoTags: ["big:1"], Size: 150_000_000, Created: now - 300, Pulled: now - 30 },
    ],
    volumes: [],
    networks: [],
  });
  const topKeys = () => [...document.querySelectorAll("#content tbody tr:not(.member)")].map((r) => r.dataset.group || r.dataset.key);

  ui.sort.images = { key: "size", desc: true };
  render();
  eq(topKeys(), ["img:app", "big:1"], "200 MB group sorts above 150 MB single image");

  ui.sort.images = { key: "size", desc: false };
  render();
  eq(topKeys(), ["big:1", "img:app"], "150 MB single image sorts above 200 MB group ascending");

  ui.sort.images = { key: "used", desc: true };
  render();
  eq(topKeys(), ["img:app", "big:1"], "2-container group sorts above 1-container single image");
});

report(R);
