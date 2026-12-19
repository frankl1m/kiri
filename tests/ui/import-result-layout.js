// parity: macos windows linux
// window: 1100x700
// After an import finishes, refreshed inventory marks imported rows with `.have`
// while keeping their `Imported` state badge (#1458). The global pull-picker
// `.have::before` dot must not bleed into `.irow.have` and shift the 4-column
// grid in either Settings -> Import or the Review Import modal.
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
const eq = (a, b, m) => { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(m + ": got " + JSON.stringify(a) + " want " + JSON.stringify(b)); };

ui.vm = "running";
kiri.on({
  type: "lists",
  containers: [],
  images: [
    { Id: "sha256:" + "1".repeat(64), RepoTags: ["postgres:16-alpine"], Size: 90_000_000, Created: 1_700_000_000, Pulled: 1_700_000_100 },
  ],
  volumes: [],
  networks: [],
});
kiri.on({
  type: "importsources",
  sources: [{ id: "docker-desktop", label: "Docker Desktop", running: true }],
});
kiri.on({
  type: "inventory",
  source: "docker-desktop",
  images: [
    { name: "postgres:16-alpine", size: "90 MB", have: false },
    { name: "redis:7-alpine", size: "40 MB", have: false },
  ],
  volumes: [],
  containers: [],
});
kiri.on({ type: "importstep", kind: "images", name: "postgres:16-alpine", state: "done" });
kiri.on({ type: "importdone", done: 1, failed: 0 });
// Refreshed inventory arrives after importdone, marking the imported image `have: true`.
kiri.on({
  type: "inventory",
  source: "docker-desktop",
  images: [
    { name: "postgres:16-alpine", size: "90 MB", have: true },
    { name: "redis:7-alpine", size: "40 MB", have: false },
  ],
  volumes: [],
  containers: [],
});

function checkImportedRow(row, label) {
  if (!row) throw new Error(label + ": missing .irow.have");
  const before = getComputedStyle(row, "::before");
  eq(before.content, "none", label + ": .irow.have must not inherit pull-picker ::before dot");
  const rowRect = row.getBoundingClientRect();
  const kids = [...row.children];
  eq(kids.length, 4, label + ": 4 grid cells (checkbox, name, In Kiri, Imported)");
  const rects = kids.map((el) => el.getBoundingClientRect());
  // All 4 cells must sit on one horizontal row, left-to-right.
  for (let i = 0; i < rects.length; i++) {
    if (Math.abs(rects[i].top + rects[i].height / 2 - (rects[0].top + rects[0].height / 2)) > 6) {
      throw new Error(`${label}: cell ${i} wrapped to another row (top=${rects[i].top} vs checkbox top=${rects[0].top})`);
    }
    if (i > 0 && rects[i].left < rects[i - 1].right - 1) {
      throw new Error(`${label}: cell ${i} overlaps or precedes cell ${i - 1}`);
    }
  }
  // Checkbox stays narrow in column 1; name takes the flexible column 2.
  if (rects[0].width > 30) {
    throw new Error(`${label}: checkbox unexpectedly wide (${rects[0].width}px)`);
  }
  if (rects[1].left > rowRect.left + 60) {
    throw new Error(`${label}: name shifted too far right (${rects[1].left - rowRect.left}px from row start)`);
  }
}

t("Settings -> Import keeps .irow.have in a single 4-column row without a green dot", () => {
  prefs.tab = "import";
  show("settings");
  const row = document.querySelector("#content .irow.have");
  checkImportedRow(row, "Settings -> Import");
});

t("Review Import modal keeps .irow.have in a single 4-column row without a green dot", () => {
  openImportModal();
  const row = document.querySelector(".imp-dialog .irow.have");
  checkImportedRow(row, "Review Import modal");
  closeImportModal();
});

t("Pull picker .pp .have still renders its moss dot badge", () => {
  openPull();
  const input = document.querySelector(".pp input");
  input.value = "postgres:16-alpine";
  input.dispatchEvent(new Event("input", { bubbles: true }));
  const badge = document.querySelector(".pp .have");
  if (!badge) throw new Error("expected a .pp .have badge for locally present postgres image");
  const before = getComputedStyle(badge, "::before");
  if (before.content === "none" || before.content === "normal") {
    throw new Error("expected .pp .have::before dot, got content=" + before.content);
  }
  closePull();
});

report(R);
