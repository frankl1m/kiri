// parity: macos windows linux
const results = [];
const test = (name, fn) => { try { fn(); results.push("PASS " + name); } catch (e) { results.push("FAIL " + name + ": " + e.message); } };
const check = (ok, message) => { if (!ok) throw new Error(message); };
const container = { Id: "redis", Names: ["/redis"], Image: "redis:alpine", State: "running", Ports: [] };
kiri.on({ type: "lists", containers: [container], images: [], volumes: [], networks: [] });
show("containers");
openDetail(container.Id);
setTab("terminal");
setTimeout(() => {
  const input = document.getElementById("term-in");
  const execs = () => sent.filter((m) => m.cmd === "exec");
  const tab = (value) => {
    input.value = value;
    input.focus();
    input.setSelectionRange(value.length, value.length);
    const n = execs().length;
    input.dispatchEvent(new KeyboardEvent("keydown", { key: "Tab", bubbles: true, cancelable: true }));
    return execs().length > n ? execs().at(-1).path : null;
  };
  const answer = (cmd, lines, code = 0) => kiri.on({ type: "exec", id: container.Id, cmd, code, output: lines.map((l) => l + "\r\n").join("") + "\n\x1eroot\x1fredis\x1f/data" });
  const complete = (value, lines, code) => { const cmd = tab(value); check(cmd, "Tab asked the container nothing"); answer(cmd, lines, code); return input.value; };
  const is = (got, want) => check(got === want, `got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);

  test("Tab completes a file, a folder and a command", () => {
    is(complete("cat /etc/hostn", ["/etc/hostname "]), "cat /etc/hostname ");
    is(complete("ls /us", ["/usr/"]), "ls /usr/");
    is(complete("ls | gre", ["grep ", "grep "]), "ls | grep ");
  });
  test("Tab stops where the matches part, then lists them", () => {
    is(complete("cat /etc/ho", ["/etc/hostname ", "/etc/hosts "]), "cat /etc/host");
    is(complete("cat Fo", ["Foo ", "Foo Bar "]), "cat Foo");
    const n = document.querySelectorAll("#term-out .body").length;
    is(complete("cat /etc/host", ["/etc/hostname ", "/etc/hosts "]), "cat /etc/host");
    const bodies = document.querySelectorAll("#term-out .body");
    check(bodies.length === n + 1, "the matches were not listed");
    is(bodies[n].textContent, "/etc/hostname\n/etc/hosts");
  });
  test("a name the shell would read otherwise is escaped, and goes back unescaped", () => {
    is(complete("cat my", ["my $(id).txt "]), "cat my\\ \\$\\(id\\).txt ");
    check(tab("cat my\\ f").includes("p='my f'"), "the escaped space was not read back");
    is(complete("cat it\\'", ["it's "]), "cat it\\'s ");
  });
  test("a word with a quote or $ in it asks nothing", () => {
    check(tab("cat 'a") === null && tab("cat $HO") === null && tab("") === null, "Tab asked for a word it can't complete");
  });
  test("an answer for a line since changed, or a failed one, changes nothing", () => {
    const cmd = tab("cat a");
    input.value = "cat b";
    answer(cmd, ["abc "]);
    is(input.value, "cat b");
    is(complete("cat a", ["abc "], 126), "cat a");
  });
  report(results);
}, 20);
