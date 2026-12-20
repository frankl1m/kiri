// parity: macos windows linux
// window: 1280x800
// Corner toasts must stack above an open update/restart card instead of
// covering its buttons, and drop back down once the card closes.
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
const eq = (a, b, m) => { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(m + ": got " + JSON.stringify(a) + " want " + JSON.stringify(b)); };
kiri.on({ type: "status", version: "0.3.4-rc.1", app: "Kiri", ours: "kiri", context: "kiri" });
kiri.on({ type: "enginestale", version: "0.0.0" });
kiri.on({ type: "notice", kind: "error", text: "Could not restart the engine: password prompt cancelled" });
t("error toast sits above the update card with no vertical overlap", () => {
  const card = document.querySelector("#updcard .updcard");
  const toastEl = document.querySelector("#toasts .toast.error");
  if (!card) throw new Error("missing #updcard .updcard");
  if (!toastEl) throw new Error("missing error toast");
  const cr = card.getBoundingClientRect(), tr = toastEl.getBoundingClientRect();
  if (tr.bottom > cr.top + 0.5) throw new Error(`toast overlaps card: toast.bottom=${tr.bottom} card.top=${cr.top}`);
  for (const btn of card.querySelectorAll("button")) {
    const br = btn.getBoundingClientRect();
    if (tr.bottom > br.top && tr.top < br.bottom && tr.right > br.left && tr.left < br.right) {
      throw new Error(`toast covers card button "${btn.textContent.trim()}"`);
    }
  }
});
t("dismissing the update card clears the extra toast bottom offset", () => {
  updateAction("enginelater");
  eq(document.querySelector("#updcard .updcard"), null, "update card hidden");
  eq($("toasts").style.getPropertyValue("--toasts-bottom"), "", "offset cleared");
});
report(R);
