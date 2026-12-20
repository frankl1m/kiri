// parity: macos windows linux
// The html template escapes values once and splices only raw(...) as markup:
// a project, service or error text full of HTML characters shows as text,
// never as injected elements, literal &lt; tags or "[object Object]", on the
// Compose page, its warning box and the Apply plan.
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
const eq = (a, b, m) => { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(m + ": got " + JSON.stringify(a) + " want " + JSON.stringify(b)); };
const click = (el) => el.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
/* What a value escaped twice (or a raw object shown) leaves in the text. */
const artifacts = (root) => ["[object Object]", "&lt;", "&gt;", "&amp;", "&quot;", "&#39;", "NaN", "undefined"].filter((s) => root.textContent.includes(s));
ui.vm = "running";
const NAME = 'shop&<img src=x>', SVC = 'db<b id="pwn">x</b>';
const ctr = { Id: "d1", Names: [`/${NAME}-1`], Image: "postgres:16", State: "running", Status: "Up 1 hour", Created: 1, Ports: [],
  Labels: { "com.docker.compose.project": NAME, "com.docker.compose.service": SVC } };
kiri.on({ type: "lists", containers: [ctr], images: [], volumes: [], networks: [] });
const services = [{ name: SVC, image: "postgres:16", build: "", ports: [], volumes: [], depends: [], networks: ["default"], kinds: [] }];
kiri.on({ type: "composeprojects", logos: {}, projects: [{ name: NAME, dir: "/w/x", files: ["/w/x/compose.yaml"], readable: true, updated: 1, services,
  containers: [{ service: SVC, id: "d1", name: `${NAME}-1`, image: "postgres:16", state: "running", status: "Up" }] }] });
show("compose");
const F = (text, hash) => kiri.on({ type: "composefile", name: NAME, path: "/w/x/compose.yaml", text, hash, mtime: 1 });
const TEXT = "services:\n  db:\n    image: postgres:16\n";
cmpOpen(NAME);
F(TEXT, "h1");
const injected = () => [!!document.getElementById("pwn"), !!document.querySelector('#content img[src="x"]'), window.PWNED === 1];

t("the Compose page shows a project and service name as text, not markup or escaped text", () => {
  click(document.querySelector('[data-cmptab="services"]'));
  eq(artifacts($("content")), [], "text artifacts");
  eq(injected(), [false, false, false], "no element made from a name");
  eq($("content").textContent.includes(NAME), true, "the project's name, as text");
});

t("a refreshed Compose page leaves an empty warning box, not [object Object]", () => {
  F(TEXT, "h1");
  eq($("cmp-warn").textContent, "", "the warning box");
});

t("the Apply plan shows a warn, a name warn and an error as text, with no escaped tags", () => {
  click(document.querySelector('[data-cmptab="file"]'));
  const ta = $("cmp-ta");
  ta.value = ta.value.replace("postgres:16", "postgres:17");
  ta.dispatchEvent(new Event("input"));
  kiri.on({ type: "composeplan", name: NAME, seq: cmp.seq, services,
    steps: [{ n: SVC, act: "chg", what: ["image"], from: "postgres:16&<x>", to: "postgres:17>y" }],
    warn: { text: 'warn <x> & "y"', errkey: "hiddenCheck", errargs: { name: "SECRET" } },
    namewarn: { text: "name <n> & m", errkey: "namesShown", errargs: {} } });
  eq(artifacts($("cmp-plan")), [], "text artifacts in the plan");
  eq(injected(), [false, false, false], "no element made from a plan's text");
  eq($("cmp-plan").querySelector(".why del.mono")?.textContent, "postgres:16&<x>", "image diff renders real <del> with escaped text");
  eq($("cmp-plan").querySelector(".why ins.mono")?.textContent, "postgres:17>y", "image diff renders real <ins> with escaped text");
  eq($("cmp-plan").textContent.includes("SECRET"), true, "the warn text, with its name");
  eq($("cmp-plan").textContent.includes("Names Docker shows may contain secret values."), true, "the name warn, as text");
  eq(!!$("cmp-plan").querySelector(".err"), true, "the error box is real markup");
});

t("a plan error says its line and text as text", () => {
  kiri.on({ type: "composeplan", name: NAME, seq: cmp.seq, services, steps: [], error: { line: 2, text: 'bad <thing> & "more"' } });
  eq(artifacts($("cmp-plan")), [], "text artifacts with an error");
  eq($("cmp-plan").textContent.includes('bad <thing> & "more"'), true, "the error text, as text");
  eq($("cmp-plan").querySelector(".err b")?.textContent, "Line 2.", "the line, in the error box");
});

t("editing a container environment renders real <b> in the change summary", () => {
  show("containers");
  openDetail("d1");
  ui.detail.info = { Id: "d1", Name: `/${NAME}-1`, Created: new Date().toISOString(), State: { Running: true, StartedAt: new Date().toISOString() },
    Config: { Image: "postgres:16", Env: ["FOO=bar"], Labels: {} }, HostConfig: {}, NetworkSettings: { Networks: {} }, Mounts: [] };
  render();
  envOpen();
  const valInput = document.querySelector('[data-envi="0"] .v');
  valInput.value = "baz<img src=x>";
  valInput.dispatchEvent(new Event("input", { bubbles: true }));
  eq(artifacts($("env-chg")), [], "no escaped markup artifacts in env change note");
  eq($("env-chg").querySelector("b")?.textContent, "1 change", "real <b> element in env change summary");
});
report(R);
