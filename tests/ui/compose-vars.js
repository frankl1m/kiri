// parity: macos windows linux
// A project's own variables are off until turned on; then the page asks for
// them, edits .env text in the compose file's editor, and saves them.
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
const eq = (a, b, m) => { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(m + ": got " + JSON.stringify(a) + " want " + JSON.stringify(b)); };
const click = (el) => el.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
const ta = () => document.querySelector("#cmp-vars-ta");

ui.vm = "running";
kiri.on({ type: "lists", containers: [{ Id: "d1", Names: ["/shop-web-1"], Image: "nginx", State: "running", Status: "Up", Created: 1, Ports: [], Labels: { "com.docker.compose.project": "shop", "com.docker.compose.service": "web" } }], images: [], volumes: [], networks: [] });
const proj = { name: "shop", dir: "/w/shop", files: ["/w/shop/compose.yaml"], readable: true, error: null, updated: 1,
  services: [{ name: "web", image: "nginx", build: "", ports: [], volumes: [], depends: [], networks: [], kinds: [] }],
  containers: [{ service: "web", id: "d1", name: "shop-web-1", image: "nginx", state: "running", status: "Up" }] };
kiri.on({ type: "composeprojects", logos: {}, projects: [proj] });
show("compose");
cmpOpen("shop");

t("the tab is there but the feature is off by default", () => {
  eq([!!document.querySelector('[data-cmptab="vars"]'), prefs.composeVars], [true, false], "tab and default");
  sent.length = 0;
  click(document.querySelector('[data-cmptab="vars"]'));
  eq([!!document.querySelector('[data-cmpvarenable]'), !!document.querySelector('[data-cmpvarsave]'), sent.filter((m) => m.type === "composevars").length],
    [true, false, 0], JSON.stringify(sent));
});

t("turning it on saves the pref and asks for the project's variables", () => {
  sent.length = 0;
  click(document.querySelector('[data-cmpvarenable]'));
  eq([prefs.composeVars, !!sent.find((m) => m.type === "setpref" && m.name === "composeVars" && m.value === true),
    sent.find((m) => m.type === "composevars")?.name], [true, true, "shop"], JSON.stringify(sent));
});

t("the answer draws the text editor and folds the names the file uses", () => {
  kiri.on({ type: "composevars", name: "shop", vars: {}, names: [{ name: "MY_TOKEN", required: true, default: false }] });
  const box = document.querySelector("#cmp-tab");
  eq([!!ta(), !!box.querySelector(".ed .gut"), !!box.querySelector("#cmp-vars-pre"), !!box.querySelector("details.vars-used"),
    box.querySelector("details.vars-used").open, !!box.querySelector('[data-cmpvarsave]')],
    [true, true, true, true, false, true], box.innerHTML.slice(0, 400));
});

t("typing .env lines keeps line numbers and Save parses the text", () => {
  ta().value = "MY_TOKEN=v-1\n# comment\nexport QUOTED=\"a b\"\nNO_EQUALS\n";
  ta().dispatchEvent(new Event("input", { bubbles: true }));
  eq([document.querySelectorAll("#cmp-vars-gut div").length, document.querySelector("#cmp-vars-pre").textContent.includes("# comment")], [5, true], "gut and highlight");
  sent.length = 0;
  click(document.querySelector('[data-cmpvarsave]'));
  const s = sent.find((m) => m.type === "composevars");
  eq([s?.name, s?.value?.vars], ["shop", { MY_TOKEN: "v-1", QUOTED: "a b" }], JSON.stringify(sent));
});

t("a saved answer fills the editor and marks the name set", () => {
  kiri.on({ type: "composevars", name: "shop", vars: { MY_TOKEN: "v-1" }, names: [{ name: "MY_TOKEN", required: true, default: false }] });
  eq([ta().value.trim(), document.querySelector("#cmp-tab").textContent.includes("Not set")], ["MY_TOKEN=v-1", false], ta().value);
});

t("comments, blank lines and quotes survive a save", () => {
  const text = "# a note\n\nexport MY_TOKEN=\"v-1\"\n";
  ta().value = text;
  ta().dispatchEvent(new Event("input", { bubbles: true }));
  sent.length = 0;
  click(document.querySelector('[data-cmpvarsave]'));
  const s = sent.find((m) => m.type === "composevars");
  eq([s?.value?.text, s?.value?.vars], [text, { MY_TOKEN: "v-1" }], JSON.stringify(sent));
  kiri.on({ type: "composevars", name: "shop", vars: { MY_TOKEN: "v-1" }, names: [], text });
  eq(ta().value, text, "the editor shows its own text again");
});

t("a refused set says so without dropping what is saved", () => {
  kiri.on({ type: "composevars", name: "shop", error: "PATH isn't a variable Kiri can set" });
  eq([!!document.querySelector("#cmp-tab .warn"), !!document.querySelector("#cmp-tab [data-cmpvarsave]")], [true, true], document.querySelector("#cmp-tab").innerHTML.slice(0, 300));
});
report(R);
