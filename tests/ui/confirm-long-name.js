// parity: macos windows linux
// Removing an anonymous volume asks about its 64-character name, which has no
// spaces: the question wraps inside the dialog instead of running past it (#1321).
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
const eq = (a, b, m) => { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(m + ": got " + JSON.stringify(a) + " want " + JSON.stringify(b)); };
const click = (el) => el.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
const ANON = "0123456789abcdef".repeat(4);
ui.vm = "running";
kiri.on({ type: "lists", containers: [], images: [], networks: [],
  volumes: [{ Name: ANON, Driver: "local", CreatedAt: new Date(Date.now() - 3600e3).toISOString(), Labels: {} }] });
show("volumes");
t("an anonymous volume's name wraps in the remove dialog", () => {
  const btn = document.querySelector(`[data-rmvol="${ANON}"]`);
  if (!btn) throw new Error("no remove button for the volume");
  click(btn);
  const dlg = document.querySelector(".scrim .dialog.alert");
  if (!dlg) throw new Error("no confirmation dialog");
  const h = dlg.querySelector("h3"), d = dlg.getBoundingClientRect(), r = h.getBoundingClientRect();
  eq(h.textContent.includes(ANON), true, "the dialog names the volume");
  eq([h.scrollWidth <= h.clientWidth + 1, r.right <= d.right + 1, dlg.scrollWidth <= dlg.clientWidth + 1], [true, true, true],
    `title ${h.scrollWidth}/${h.clientWidth}, right ${Math.round(r.right)} in ${Math.round(d.right)}`);
  click(dlg.querySelector("[data-close]"));
});
report(R);
