// Images table: Repository and Tag get primary width while ID, Size, Created,
// Pulled, and Actions stay compact, full values appear in title tooltips, and
// all data columns remain resizable.
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
const eq = (a, b, m) => { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(m + ": got " + JSON.stringify(a) + " want " + JSON.stringify(b)); };
const ok = (v, m) => { if (!v) throw new Error(m); };

const nowS = Date.now() / 1000;
const LONG_REPO = "registry.internal.company.com/platform/backend/api-gateway";
const MED_TAG = "1.0.5-php8.3-fpm";
const LONG_TAG = "v2.14.0-ubuntu-jammy-amd64-extra-build-12345";
const EVIL_REPO = 'untrusted-repo/team/svc"<img>';
const EVIL_TAG = '1.0-tag"<b>';

kiri.on({
  type: "lists",
  containers: [{ Id: "c1", Names: ["/web"], Image: `${LONG_REPO}:${MED_TAG}`, ImageID: "sha256:" + "a".repeat(64), State: "running", Status: "Up 1 hour", Created: nowS - 3600, Ports: [], Labels: {} }],
  images: [
    { Id: "sha256:" + "a".repeat(64), RepoTags: [`${LONG_REPO}:${MED_TAG}`], Size: 145600000, Created: nowS - 86400 * 3, Pulled: nowS - 60 },
    { Id: "sha256:" + "b".repeat(64), RepoTags: [`ghcr.io/org/service:${LONG_TAG}`], Size: 84200000, Created: nowS - 86400 * 12, Pulled: nowS - 1800 },
    { Id: "sha256:" + "c".repeat(64), RepoTags: [`${EVIL_REPO}:${EVIL_TAG}`], Size: 12000000, Created: nowS - 86400 * 20, Pulled: nowS - 7200 },
  ],
  volumes: [],
  networks: [],
});

const colWidths = () => {
  const tbl = document.querySelector("#content table[data-view=images]");
  return Object.fromEntries([...tbl.tHead.rows[0].cells].filter((c) => !c.classList.contains("ck")).map((c) => [c.textContent.replace(/[↑↓]/g, "").trim(), c.offsetWidth]));
};

t("Repository and Tag dominate at 1200px and 1377px while compact columns stay tight", () => {
  for (const [w, minRepo, minTag] of [[1200, 190, 120], [1377, 320, 145], [1600, 500, 165]]) {
    document.body.style.width = `${w}px`;
    show("images");
    fitColumns();
    const ws = colWidths();
    ok(ws.Repository >= minRepo, `W=${w}: Repository ${ws.Repository} < ${minRepo} (${JSON.stringify(ws)})`);
    ok(ws.Tag >= minTag, `W=${w}: Tag ${ws.Tag} < ${minTag} (${JSON.stringify(ws)})`);
    ok(ws.Repository > ws.Tag, `W=${w}: Repository ${ws.Repository} not wider than Tag ${ws.Tag}`);
    ok(ws.Tag > ws.Size && ws.Tag > ws.Created && ws.Tag > ws.Pulled, `W=${w}: Tag ${ws.Tag} not wider than compact cols ${JSON.stringify(ws)}`);
    ok(ws.Size <= 80, `W=${w}: Size ${ws.Size} > 80`);
    ok(ws.Created <= 95, `W=${w}: Created ${ws.Created} > 95`);
    ok(ws.Pulled <= 95, `W=${w}: Pulled ${ws.Pulled} > 95`);
    ok(ws.Actions <= 130, `W=${w}: Actions ${ws.Actions} > 130`);
    const tagPillEl = document.querySelector(`#content tr[data-key="${LONG_REPO}:${MED_TAG}"] .tag`);
    ok(tagPillEl.scrollWidth <= tagPillEl.clientWidth + 1, `W=${w}: "${MED_TAG}" clipped (${tagPillEl.scrollWidth} > ${tagPillEl.clientWidth})`);
    const idTd = document.querySelector(`#content tr[data-key="${LONG_REPO}:${MED_TAG}"] .col-id`);
    const copy = idTd.querySelector(".copy");
    ok(copy.getBoundingClientRect().right <= idTd.getBoundingClientRect().right + 0.5, `W=${w}: ID copy button overflows cell`);
    ok(idTd.scrollWidth <= idTd.clientWidth + 1, `W=${w}: ID cell clipped (${idTd.scrollWidth} > ${idTd.clientWidth})`);
    const sizeTd = document.querySelector(`#content tr[data-key="${LONG_REPO}:${MED_TAG}"] .r.num`);
    ok(sizeTd.scrollWidth <= sizeTd.clientWidth + 1, `W=${w}: Size "${sizeTd.textContent}" clipped (${sizeTd.scrollWidth} > ${sizeTd.clientWidth})`);
    const createdTd = document.querySelector(`#content tr[data-key="${LONG_REPO}:${MED_TAG}"] .col-created`);
    ok(/^\d+(s|min|hr|d)$/.test(createdTd.textContent.trim()), `W=${w}: Created "${createdTd.textContent}" not compact`);
  }
});

t("wide viewports give extra room to Repository and cap Tag instead of hoarding dead whitespace", () => {
  const styleWs = () => [...document.querySelectorAll("#content table[data-view=images] thead th:not(.ck)")].map((c) => c.style.width);
  document.body.style.width = "1600px";
  show("images");
  fitColumns();
  const ws1600 = colWidths(), sw1600 = styleWs();
  document.body.style.width = "1920px";
  fitColumns();
  const ws1920 = colWidths(), sw1920 = styleWs();
  ok(ws1920.Repository > ws1600.Repository + 200, `1920px Repository ${ws1920.Repository} vs 1600px ${ws1600.Repository}`);
  ok(ws1920.Tag <= 185, `Tag grew past pill cap: ${ws1920.Tag}`);
  eq(sw1920.slice(3, 7), sw1600.slice(3, 7), "ID, Size, Created, and Pulled style widths stay fixed at their compact minimums on ultrawide");
});

t("full repository and tag appear in title tooltips and HTML characters stay escaped", () => {
  document.body.style.width = "1200px";
  show("images");
  fitColumns();
  const r1 = document.querySelector(`#content tr[data-key="${LONG_REPO}:${MED_TAG}"]`);
  eq(r1.querySelector(".name").title, LONG_REPO, "long repository title");
  eq(r1.querySelector(".tag").title, MED_TAG, "medium tag title");
  const r2 = document.querySelector(`#content tr[data-key="ghcr.io/org/service:${LONG_TAG}"]`);
  eq(r2.querySelector(".tag").title, LONG_TAG, "long tag title");
  const evilRow = [...document.querySelectorAll("#content tbody tr")].find((r) => r.dataset.key === `${EVIL_REPO}:${EVIL_TAG}`);
  ok(evilRow, "evil row rendered");
  eq(evilRow.querySelector(".name").title, EVIL_REPO, "escaped repository title");
  eq(evilRow.querySelector(".tag").title, EVIL_TAG, "escaped tag title");
  eq(document.querySelector("#content tbody img, #content tbody b"), null, "no raw HTML injected");
});

t("active pull rows also clip and expose repository and tag titles", () => {
  const pullRepo = "harbor.example.com/platform/very/deeply/nested/service";
  ui.pulls.set(`${pullRepo}:${MED_TAG}`, { name: `${pullRepo}:${MED_TAG}`, phase: "pulling", got: 50, total: 100 });
  show("images");
  const pr = document.querySelector(`#content tr[data-key="pull:${pullRepo}:${MED_TAG}"]`);
  ok(pr, "pull row present");
  ok(pr.querySelector(".name").closest("td").classList.contains("clip"), "pull repo cell clips");
  eq(pr.querySelector(".name").title, pullRepo, "pull repo title");
  eq(pr.querySelector(".tag").title, MED_TAG, "pull tag title");
  ui.pulls.clear();
  show("images");
});

t("all data columns keep resize handles, resize smoothly, and reset on double-click", () => {
  document.body.style.width = "1377px";
  show("images");
  fitColumns();
  for (const k of ["repo", "tag", "used", "id", "size", "created"]) {
    ok(document.querySelector(`#content th[data-sort="${k}"] .col-resize`), `${k} has resize edge`);
  }
  const grip = document.querySelector('#content th[data-sort="repo"] .col-resize');
  const box = grip.getBoundingClientRect();
  const x = box.left + 2, y = box.top + 4;
  const before = colWidths();
  const ptr = (type, dx) => new PointerEvent(type, { bubbles: true, button: 0, clientX: x + dx, clientY: y, pointerId: 1 });
  grip.dispatchEvent(ptr("pointerdown", 0));
  document.dispatchEvent(ptr("pointermove", -40));
  document.dispatchEvent(ptr("pointerup", -40));
  const after = colWidths();
  ok(after.Repository < before.Repository && after.Tag > before.Tag, `drag shifted Repo ${before.Repository}->${after.Repository}, Tag ${before.Tag}->${after.Tag}`);
  ok(widths().images?.cols?.length === 7, "saved resized widths for images");
  grip.dispatchEvent(new MouseEvent("dblclick", { bubbles: true }));
  eq(widths().images, undefined, "double-click reset saved widths");
});

t("narrow viewports and light/dark themes keep every action button inside its column", () => {
  for (const theme of ["dark", "light"]) {
    document.documentElement.dataset.theme = theme;
    for (const w of [760, 900, 1100]) {
      document.body.style.width = `${w}px`;
      show("images");
      fitColumns();
      const tbl = document.querySelector("#content table[data-view=images]");
      ok(tbl.scrollWidth <= tbl.clientWidth + 1, `${theme} W=${w}: table overflows (${tbl.scrollWidth} > ${tbl.clientWidth})`);
      for (const r of tbl.tBodies[0].rows) {
        const td = r.cells[r.cells.length - 1];
        const colR = td.getBoundingClientRect().right;
        for (const b of td.querySelectorAll("button")) {
          ok(b.getBoundingClientRect().right <= colR + 0.5, `${theme} W=${w}: button past Actions column`);
        }
      }
    }
  }
  document.documentElement.removeAttribute("data-theme");
  document.body.style.width = "";
});

report(R);
