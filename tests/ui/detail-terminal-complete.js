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
  const answer = (cmd, lines, code = 0) => kiri.on({ type: "exec", id: container.Id, cmd, code, output: lines.map((l) => l + "\r\n").join("") });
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
    for (const line of ["cat 'a", "cat $HO", "", 'cat "my f', "echo 'a; gr"]) check(tab(line) === null, `Tab asked about ${line}`);
    check(tab("cat 'a b' it\\'s f"), "Tab asked nothing after quotes that were closed");
  });
  test("an answer for a line since changed, or a failed one, changes nothing", () => {
    const cmd = tab("cat a");
    input.value = "cat b";
    answer(cmd, ["abc "]);
    is(input.value, "cat b");
    is(complete("cat a", ["abc "], 126), "cat a");
  });
  test("a late answer does not bring back the folder it was asked in", () => {
    const cmd = tab("cat a");
    check(!cmd.includes("$PWD"), "the completion reports a folder");
    kiri.on({ type: "exec", id: container.Id, cmd: "cd /tmp", code: 0, output: "\n\x1eroot\x1fredis\x1f/tmp" });
    answer(cmd, ["abc "]);
    is(ui.detail.term.cwd, "/tmp");
  });
  test("a name with the prompt's marker in it is only a name", () => {
    const { user, host, cwd } = ui.detail.term;
    complete("cat a", ["a\x1emallory\x1fh\x1f/x "]);
    complete("cat a", ["a\x1eb "]);
    is(JSON.stringify([ui.detail.term.user, ui.detail.term.host, ui.detail.term.cwd]), JSON.stringify([user, host, cwd]));
  });
  test("half an emoji is never filled in", () => {
    is(complete("cat a", ["a\u{1F600} ", "a\u{1F601} "]), "cat a");
  });
  test("overlapping Tab completions do not leak into output or corrupt the prompt", () => {
    const { user, host, cwd } = ui.detail.term;
    const beforeOut = document.querySelectorAll("#term-out .body").length;
    const cmd1 = tab("cat a");
    const cmd2 = tab("cat ab");
    check(cmd1 && cmd2 && cmd1 !== cmd2, "two distinct Tab requests");
    // Late reply for the superseded first Tab, containing a fake PS1 marker.
    answer(cmd1, ["a\x1emallory\x1fh\x1f/pwn "]);
    is(input.value, "cat ab");
    is(document.querySelectorAll("#term-out .body").length, beforeOut);
    is(JSON.stringify([ui.detail.term.user, ui.detail.term.host, ui.detail.term.cwd]), JSON.stringify([user, host, cwd]));
    // The second Tab still completes normally.
    answer(cmd2, ["abc.txt "]);
    is(input.value, "cat abc.txt ");
  });
  report(results);
}, 20);
