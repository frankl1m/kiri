// An empty list's words wrap over two lines with commands in chips (docker run, the context's name): each chip
// fits in its own line, so a chip never touches the one on the line above or below it.
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
const eq = (a, b, m) => { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(m + ": got " + JSON.stringify(a) + " want " + JSON.stringify(b)); };
ui.vm = "running";
kiri.on({ type: "status", version: "0.1.4", dev: true, app: "Kiri", ours: "kiri", context: "kiri" });
kiri.on({ type: "lists", containers: [], images: [], volumes: [], networks: [] });
const chips = (view) => {
  show(view);
  const p = document.querySelector("#content .empty p");
  return { line: parseFloat(getComputedStyle(p).lineHeight), boxes: [...p.querySelectorAll("code")].map((c) => c.getBoundingClientRect()) };
};
t("Containers: docker run and kiri sit on two lines", () => {
  const { boxes } = chips("containers");
  eq([boxes.length, boxes[1].top > boxes[0].top], [2, true], "two chips, one line each");
});
for (const view of ["containers", "images", "volumes", "networks"]) t(`${view}: every chip fits in its line, with room between lines`, () => {
  const { line, boxes } = chips(view);
  eq(boxes.length > 0, true, "has chips");
  eq(boxes.filter((b) => b.height > line - 2).map((b) => [b.height, line]), [], "chips taller than their line");
  for (const a of boxes) for (const b of boxes) if (b.top > a.top + 1) eq(b.top - a.bottom >= 2, true, `gap between lines (${(b.top - a.bottom).toFixed(1)}px)`);
});
report(R);
