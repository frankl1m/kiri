// parity: macos windows linux
// window: 1100x700
// A running container's health check shows beside its uptime (#1312): the
// engine puts it in Status as `docker ps` does, and the window shows it under
// the uptime, where it fits a narrow State column, with a yellow dot while it
// starts and red once it fails. Without one, or paused, the state reads as before.
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
const eq = (a, b, m) => { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(m + ": got " + JSON.stringify(a) + " want " + JSON.stringify(b)); };

const nowS = Date.now() / 1000;
const ctr = (Id, Status, State = "running") => ({ Id, Names: ["/" + Id], Image: "postgres", State, Status, KiriStartedAt: nowS - 59 * 60, Created: nowS - 600, Ports: [], Labels: {} });
ui.containers = [
  ctr("starting", "Up 59 minutes (health: starting)"),
  ctr("healthy", "Up 59 minutes (healthy)"),
  ctr("sick", "Up 59 minutes (unhealthy)"),
  ctr("plain", "Up 59 minutes"),
  ctr("held", "Up 59 minutes (Paused)", "paused"),
];
show("containers");
const pill = (id) => document.querySelector(`#content .pill[data-live="${id}"]`);
const seen = (id) => { const p = pill(id), h = p.parentElement.querySelector(".health"); return [p.textContent, h?.textContent || "", p.title]; };

t("the list shows each health check's state under the uptime", () => {
  eq(seen("starting"), ["Up 59 min", "starting", "Up 59 min · starting"], "starting");
  eq(seen("healthy"), ["Up 59 min", "healthy", "Up 59 min · healthy"], "healthy");
  eq(seen("sick"), ["Up 59 min", "unhealthy", "Up 59 min · unhealthy"], "unhealthy");
});

t("no health check, or paused: as before", () => {
  eq(seen("plain"), ["Up 59 min", "", "Up 59 min"], "no health check");
  eq(seen("held"), ["Up 59 min (Paused)", "", "Up 59 min (Paused)"], "paused");
});

t("yellow while it starts, red once it fails", () => {
  const dot = (id) => getComputedStyle(pill(id), "::before").backgroundColor;
  const css = (v) => { const s = document.createElement("span"); s.style.color = `var(${v})`; document.body.append(s); const c = getComputedStyle(s).color; s.remove(); return c; };
  eq(dot("starting"), css("--sun"), "starting");
  eq(dot("sick"), css("--red"), "unhealthy");
  eq(dot("healthy"), css("--moss"), "healthy");
});

// The State cell's contents end before its padding does, and the row is no taller for the word.
const fits = () => {
  for (const id of ["starting", "healthy", "sick"]) {
    const td = pill(id).closest("td"), end = td.getBoundingClientRect().right - parseFloat(getComputedStyle(td).paddingRight);
    for (const el of [pill(id), td.querySelector(".health")]) {
      const r = document.createRange(); r.selectNodeContents(el);
      if (r.getBoundingClientRect().right > end + 0.5) throw new Error(`"${el.textContent}" is cut off by ${Math.ceil(r.getBoundingClientRect().right - end)}px in a ${Math.round(td.offsetWidth)}px column`);
    }
    eq(td.parentElement.offsetHeight, pill("plain").closest("tr").offsetHeight, id + "'s row height");
  }
};
t("all of it is readable in a 1100px window", fits);
t("and in a 1000px one, which has no Created column", () => {
  const css = document.head.appendChild(document.createElement("style"));
  css.textContent = `.col-created { display: none; } #content { width: ${$("content").offsetWidth - 100}px; }`;
  fitColumns();
  try { fits(); } finally { css.remove(); fitColumns(); }
});

t("a Compose map card, short of room, has the word in place of the uptime", () => {
  const card = (id) => { const d = document.createElement("div"); d.innerHTML = cmpSvcPill({ containers: [{ id, service: id }] }, id); const p = d.firstChild; return [p.textContent, p.title, "live" in p.dataset]; };
  eq(card("starting"), ["starting", "Up 59 min · starting", false], "starting");
  eq(card("sick"), ["unhealthy", "Up 59 min · unhealthy", false], "unhealthy");
  eq(card("healthy"), ["Up 59 min", "Up 59 min · healthy", true], "healthy");
});

t("the container's page shows it too", () => {
  document.querySelector('[data-detail="sick"]').click();
  eq(seen("sick"), ["Up 59 min", "unhealthy", "Up 59 min · unhealthy"], "page");
});

report(R);
