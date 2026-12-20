// parity: macos windows linux
// Saving project variables asks for the plan again; a plan that says a
// variable changed enables Apply, and Apply sends the compose file as it is.
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
const eq = (a, b, m) => { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(m + ": got " + JSON.stringify(a) + " want " + JSON.stringify(b)); };
const click = (el) => el.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));

ui.vm = "running";
kiri.on({ type: "lists", containers: [{ Id: "d1", Names: ["/shop-web-1"], Image: "nginx", State: "running", Status: "Up", Created: 1, Ports: [], Labels: { "com.docker.compose.project": "shop", "com.docker.compose.service": "web" } }], images: [], volumes: [], networks: [] });
const proj = { name: "shop", dir: "/w/shop", files: ["/w/shop/compose.yaml"], readable: true, error: null, updated: 1,
  services: [{ name: "web", image: "nginx", build: "", ports: [], volumes: [], depends: [], networks: [], kinds: [] }],
  containers: [{ service: "web", id: "d1", name: "shop-web-1", image: "nginx", state: "running", status: "Up" }] };
kiri.on({ type: "composeprojects", logos: {}, projects: [proj] });
show("compose");
cmpOpen("shop");
const TEXT = "services:\n  web:\n    image: nginx\n";
kiri.on({ type: "composefile", name: "shop", path: "/w/shop/compose.yaml", mtime: 1, text: TEXT, hash: "h1" });
prefs.composeVars = true;
click(document.querySelector('[data-cmptab="vars"]'));
kiri.on({ type: "composevars", name: "shop", vars: {}, names: [] });

t("before a change: the editor is ready and Apply is off", () => {
  eq([!!document.querySelector("#cmp-vars-ta"), document.querySelector('[data-cmpapply]').disabled], [true, true], document.querySelector("#cmp-acts").innerHTML);
});

// The composefile event asked for a plan; let that one go before the save.
setTimeout(() => {
  sent.length = 0;
  const ta = document.querySelector("#cmp-vars-ta");
  ta.value = "DEMO_VAR=hello\n";
  ta.dispatchEvent(new Event("input", { bubbles: true }));
  click(document.querySelector('[data-cmpvarsave]'));
  t("Save sends the parsed variables", () => {
    const s = sent.find((m) => m.type === "composevars");
    eq([s?.name, s?.value?.vars], ["shop", { DEMO_VAR: "hello" }], JSON.stringify(sent));
  });
  kiri.on({ type: "composevars", name: "shop", vars: { DEMO_VAR: "hello" }, names: [] });
  setTimeout(() => {
    t("a saved answer asks for the plan again", () => {
      eq(sent.filter((m) => m.type === "composeplan").length, 1, JSON.stringify(sent));
    });
    t("a plan step caused by the variable enables Apply", () => {
      kiri.on({ type: "composeplan", name: "shop", seq: cmp.seq, steps: [{ n: "web", act: "chg", what: ["vars"] }] });
      eq(document.querySelector('[data-cmpapply]').disabled, false, document.querySelector("#cmp-acts").innerHTML);
    });
    t("Apply sends the file unchanged, with its base hash", () => {
      sent.length = 0;
      click(document.querySelector('[data-cmpapply]'));
      const a = sent.find((m) => m.type === "composeapply");
      eq([a?.value?.text, a?.value?.base], [TEXT, "h1"], JSON.stringify(sent));
    });
    report(R);
  }, 500);
}, 600);
