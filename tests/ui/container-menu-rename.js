// parity: macos windows linux
// The container's ⋯ menu renames it (#1291): a dialog with its name, a name
// Docker would refuse stays in the dialog, and kiri-k8s (Kubernetes finds it
// by name) has no Rename; nor do a Compose project's containers (compose-*.js).
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
const eq = (a, b, m) => { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(m + ": got " + JSON.stringify(a) + " want " + JSON.stringify(b)); };
const renames = (from) => sent.slice(from).filter((m) => m.cmd === "container" && m.action === "rename").map((m) => [m.id, m.name]);
const submit = (value) => { $("rename-name").value = value; document.querySelector("#rename-form [type=submit]").click(); };

show("containers");
for (const view of ["list", "detail"]) {
  if (view === "detail") document.querySelector('[data-detail="a1"]').click();
  t("Rename from the " + view + " menu", () => {
    document.querySelector('[data-more="a1"]').click();
    document.querySelector(".menu [data-rename]").click();
    eq(!!document.querySelector(".menu"), false, "the menu closes");
    eq($("rename-name")?.value, "web", "the field holds the name");
    const before = sent.length;
    submit("-web");
    eq(renames(before), [], "a name starting with - is not sent");
    submit("w");
    eq(renames(before), [], "a one-letter name is not sent");
    eq(!!$("rename-form"), true, "the dialog stays open on a bad name");
    submit("/api.v2_x-1");
    eq(renames(before), [["a1", "api.v2_x-1"]], "the new name, without its slash");
    eq(!!$("rename-form"), false, "the dialog closes");
  });
}

t("the same name sends nothing", () => {
  document.querySelector('[data-more="a1"]').click();
  document.querySelector(".menu [data-rename]").click();
  const before = sent.length;
  submit("web");
  eq(renames(before), [], "renames");
  eq(!!$("rename-form"), false, "the dialog closes");
});

t("kiri-k8s has no Rename", () => {
  ui.containers.push({ Id: "k8s1", Names: ["/kiri-k8s"], Image: "rancher/k3s:v1.37.1-k3s1", State: "running", Status: "Up", Ports: [], Labels: { "dev.kiri.k8s": "1" } });
  show("containers");
  const more = document.querySelector('[data-more="k8s1"]');
  if (!more) throw new Error("no ⋯ for kiri-k8s");
  more.click();
  eq(!!document.querySelector(".menu [data-rename]"), false, "Rename in the menu");
  closeMenu();
});

report(R);
