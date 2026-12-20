/* Kiri plugin runtime for the window (api/plugins.md §3, §5).
   Spliced into index.html by assemble.rs and scripts/ui-test.py.
   Plugins never ship HTML: every place (A-N, settings, install prompt, manager)
   is rendered here in Kiri's own classes and tokens from plain JSON data. */
(() => {
"use strict";

const TONE = { good: "good", warning: "warning", bad: "bad", plain: "plain", info: "info" };

const P = {
  list: [],
  byId: {},
  folded: new Set(),
  pinned: new Set((() => { try { return JSON.parse(localStorage.getItem("kiri.pl.pinned") || "[]"); } catch { return []; } })()),
  shareFilter: "", // "" = Kiri Share, or "<pluginId>"
  shareTunnels: {}, // containerName -> [{ pluginId, label }]
  hidden: new Set((() => { try { return JSON.parse(localStorage.getItem("kiri.pl.hidden") || "[]"); } catch { return []; } })()),
  page: null,      // null | "plugins" | "plugins:activity" | "<id>" | "<id>:<pageId>"
  mgrTab: "installed",
  tab: null,       // null | "<id>|<tabId>"
  set: null,       // null | "<id>"
  panel: null,
  reqSeq: 1,
  pending: new Map(), // reqId -> { resolve, reject }
  cache: new Map(),   // cacheKey -> { state: "loading"|"ok"|"err", data, error }
  activity: [],
  catalog: [],
  search: "",
  filter: "all", // "all" | "providers" | "tools"
  setErrors: {},
  mgrAll: false,        // every one of Your plugins shown
  catOpen: new Set(),   // catalogue sections shown in full
  sort: "name",         // "name" | "used"
  only: { verified: true, folders: true },
  ptab: "overview",     // the plugin page's tab
  draft: {},            // id -> { key: value } typed and not saved
  resave: {},           // id -> true: something changed while a save was out
  acct: {},             // id -> { state, who, detail, error, at } from settings.check
  actf: "all",          // activity filter
  actPage: 1,           // page on screen when the window holds every line itself (actLocal)
  actSize: 15,          // lines a page
  actSeq: 0,            // number of the last page asked of the engine; only its reply is shown
  promptReq: 0,         // monotonic id for in-flight directory install prompts
  actWant: null,        // { pid, f, scope, page, size } of that request
  actShown: null,       // { scope, offset, size, total } of the engine page in P.activity
  actLocal: false,      // the last reply was every line, with no total: page and filter here
  actCounts: {},        // id -> lines kept for that plugin, from the engine
  actCopied: false,
  logLimit: {},         // logKey -> visible line count for b.log blocks
  saving: {},           // id -> { at, vals } while a plugin's settings are being saved
  recheck: {},          // id -> true: check the account once the saved key shows
  replacing: "",        // "<id>|<key>" of the secret being replaced
  editing: new Set(),   // "<id>|<key>" of saved settings opened with Edit
};

const plEsc = (s) => esc(String(s ?? ""));
const ic = (name, cls = "i") => `<svg class="${cls}" viewBox="0 0 256 256" aria-hidden="true"><path d="${PH[name] || PH.plug}"/></svg>`;
const pluginsOn = () => !!(typeof prefs !== "undefined" && prefs.pluginsEnabled === true);
const enabled = () => (pluginsOn() ? P.list.filter((p) => p.on) : []);
const ctrOf = (id) => (ui.containers || []).find((c) => c.Id === id || c.Names?.[0] === "/" + id);
const cname = (c) => (c?.Names?.[0] || c?.Id?.slice(0, 12) || "").replace(/^\//, "");

/* ---------- CSS for plugin places (uses Kiri's design tokens) ---------- */
const css = document.createElement("style");
css.textContent = `
.plmark{display:inline-grid;place-items:center;width:var(--ps);height:var(--ps);border-radius:calc(var(--ps)*.28);background:color-mix(in srgb,var(--pc) 18%,transparent);color:var(--pc);flex:none;box-shadow:inset 0 0 0 1px color-mix(in srgb,var(--pc) 38%,transparent)}
.plmark svg{width:64%;height:64%;fill:currentColor}
.plmark svg.stroke{fill:none;stroke:currentColor;stroke-width:2.1;stroke-linecap:round;stroke-linejoin:round}
.plmark b{font:700 calc(var(--ps)*.46)/1 var(--ui-font);color:var(--pc);letter-spacing:-.02em}
nav button .plmark{margin-inline:0}
.navlabel .plmark{margin-inline-end:7px}
.navlabel.plsec{display:flex;align-items:center}
.navlabel.plsec .plcaret{margin-inline-start:6px;color:var(--faint);font-size:var(--fs-small);text-transform:none}
nav.plside[hidden]{display:none}
#statusbar .plnote{display:inline-flex;align-items:center;gap:6px}
#statusbar .plnote i.t{width:6px;height:6px;border-radius:50%;display:inline-block}
#statusbar .plnote i.t.good{background:var(--moss)} #statusbar .plnote i.t.warning{background:var(--sun)} #statusbar .plnote i.t.bad{background:var(--red)} #statusbar .plnote i.t.info{background:var(--blue)}
#statusbar .plnote.warning span{color:var(--sun-text)} #statusbar .plnote.bad span{color:var(--red-text)}
#statusbar .plmore{font-weight:600}
.plpanel{position:fixed;z-index:9;width:300px;max-width:calc(100vw - 16px);background:var(--panel);border:1px solid var(--line);border-radius:10px;box-shadow:0 14px 40px rgba(0,0,0,.35);padding:12px 12px 10px;display:grid;gap:8px}
.plpanel .ph{display:flex;align-items:center;gap:8px;font-weight:600}
.plpanel .ph small{margin-inline-start:auto;color:var(--faint);font-weight:500;font-size:var(--fs-small);background:color-mix(in srgb,var(--text) 6%,transparent);padding:1px 6px;border-radius:4px}
.plpanel ul{list-style:none;padding:0;margin:0;display:grid;gap:5px}
.plpanel li{display:flex;gap:8px;align-items:baseline;color:var(--text);word-break:break-word;overflow-wrap:anywhere}
.plpanel li::before{content:"";width:5px;height:5px;border-radius:50%;background:var(--faint);flex:none;transform:translateY(-2px)}
.plpanel li.good::before{background:var(--moss)} .plpanel li.warning::before{background:var(--sun)} .plpanel li.bad::before{background:var(--red)} .plpanel li.info::before{background:var(--blue)}
.plpanel .pb{display:flex;gap:6px;justify-content:flex-end;padding-top:2px}
.plpanel .pfoot{display:flex;align-items:center;justify-content:space-between;gap:8px;font-size:var(--fs-small);color:var(--faint);border-top:1px solid var(--line);padding-top:7px}
.plpanel .pfoot .pa{display:inline-flex;gap:10px}
.plpanel .pfoot button{background:none;border:0;padding:0;color:var(--muted);font:500 var(--fs-small) var(--ui-font);cursor:pointer}
.plpanel .pfoot button:hover{color:var(--text)}
.menu .plsep{height:1px;background:var(--line);margin:4px 6px}
.menu button.plitem,.menu button.plsub{display:flex;align-items:center;gap:8px}
.menu button.plsub::after{content:"›";margin-inline-start:auto;color:var(--faint);padding-inline-start:16px}
.menu.plsubmenu{z-index:8}
.menu button .kiriown{width:14px;height:14px;fill:var(--muted);flex:none}
.menu button small{color:var(--faint);margin-inline-start:auto;padding-inline-start:12px;font-size:var(--fs-small)}
.dtabs > button[data-pltab],.bl-tabs > button[data-pltab]{display:inline-flex;align-items:center;gap:6px}
.dfacts .plfact dt{display:flex;align-items:center;gap:6px}
.plheadfact{display:inline-flex;align-items:center;gap:6px;height:22px;padding:0 8px;border-radius:999px;border:1px solid var(--line);color:var(--muted);font-size:var(--fs-small);white-space:nowrap}
.plheadfact.good{color:var(--moss)} .plheadfact.warning{color:var(--sun-text)} .plheadfact.bad{color:var(--red-text)}
th.plcol .plth{display:inline-flex;align-items:center;gap:5px}
.plbadge{display:inline-flex;align-items:center;height:20px;padding:0 7px;border-radius:5px;font:600 var(--fs-small)/1 var(--ui-font);white-space:nowrap;background:color-mix(in srgb,var(--text) 7%,transparent);color:var(--muted)}
.plbadge.good{background:color-mix(in srgb,var(--moss) 16%,transparent);color:var(--moss)}
.plbadge.warning{background:color-mix(in srgb,var(--sun) 18%,transparent);color:var(--sun-text)}
.plbadge.bad{background:color-mix(in srgb,var(--red) 16%,transparent);color:var(--red-text)}
.plbadge.info{background:color-mix(in srgb,var(--blue) 16%,transparent);color:var(--blue-light)}
.plbody{display:grid;gap:14px;padding-bottom:24px;max-width:1100px}
.plbody h3.plh{font:600 var(--fs-head)/1.3 var(--ui-font);margin:6px 0 -6px;display:flex;align-items:baseline;gap:8px}
.plbody h3.plh small{font:400 var(--fs) var(--ui-font);color:var(--muted)}
.plbody p.pltext{color:var(--muted);max-width:720px;line-height:1.5}
.plnotice{display:flex;align-items:center;gap:10px;padding:9px 12px;border-radius:8px;border:1px solid var(--line);background:var(--panel)}
.plnotice::before{content:"";width:8px;height:8px;border-radius:50%;background:var(--faint);flex:none}
.plnotice.good::before{background:var(--moss)} .plnotice.warning::before{background:var(--sun)} .plnotice.bad::before{background:var(--red)} .plnotice.info::before{background:var(--blue)}
.plnotice.warning{border-color:color-mix(in srgb,var(--sun) 40%,var(--line))} .plnotice.bad{border-color:color-mix(in srgb,var(--red) 45%,var(--line))}
.plnotice span{flex:1}
.pltiles{display:grid;grid-template-columns:repeat(var(--n),minmax(0,1fr));gap:10px}
.pltiles .scard{display:grid;gap:3px;padding:11px 13px;border:1px solid var(--line);border-radius:9px;background:var(--panel)}
.pltiles .scard .k{color:var(--muted);font-size:var(--fs-small)}
.pltiles .scard b{font:600 var(--fs-title)/1.2 var(--ui-font)}
.pltiles .scard b.good{color:var(--moss)} .pltiles .scard b.warning{color:var(--sun-text)} .pltiles .scard b.bad{color:var(--red-text)} .pltiles .scard b.info{color:var(--blue-light)}
.pltiles .scard .sub{color:var(--faint);font-size:var(--fs-small)}
.pltable{width:100%;border-collapse:collapse;table-layout:auto}
.pltable th{text-align:start;font:600 var(--fs-small) var(--ui-font);color:var(--faint);text-transform:uppercase;letter-spacing:.05em;padding:0 10px 8px;border-bottom:1px solid var(--line)}
.pltable td{padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:middle}
.pltable tr:hover td{background:var(--row-hover)}
.pltable td.ra,.pltable th.ra{text-align:end;width:1%}
.pltable td .link{color:var(--blue-light);cursor:pointer;background:none;border:0;padding:0;font:inherit}
.pllog{font:var(--fs-log) var(--mono-font);background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:10px 12px;max-height:280px;overflow:auto;display:grid;gap:2px;-webkit-user-select:text;user-select:text}
.pllog .lw{color:var(--sun-text)} .pllog .le{color:var(--red-text)}
.pllog .follow{color:var(--moss);font-family:var(--ui-font);font-size:var(--fs-small);margin-top:4px}
.plbtns{display:flex;gap:8px;flex-wrap:wrap}
.plform{display:grid;gap:0;border:1px solid var(--line);border-radius:9px;background:var(--panel);padding:4px 14px}
.plform .pref{border-bottom:1px solid var(--line)}
.plform .pref:last-of-type{border-bottom:0}
.plform .fsub{display:flex;justify-content:flex-end;gap:8px;padding:10px 0}
.plcols{display:grid;grid-template-columns:minmax(0,1.35fr) minmax(0,1fr);gap:16px;align-items:start}
.plcols > div{display:grid;gap:14px}
.plby{display:flex;align-items:center;gap:7px;color:var(--faint);font-size:var(--fs-small);margin-top:-4px}
.plby b{color:var(--muted);font-weight:600}
.plempty{display:grid;place-items:center;text-align:center;padding:48px 0;gap:8px;color:var(--muted)}
.plempty h3{color:var(--text);font:600 var(--fs-head) var(--ui-font)}
.plswitch{width:30px;height:18px;border-radius:9px;background:var(--line);position:relative;border:0;cursor:pointer;flex:none}
.plswitch::after{content:"";position:absolute;top:2px;inset-inline-start:2px;width:14px;height:14px;border-radius:50%;background:#fff;transition:inset-inline-start .15s}
.plswitch[aria-checked=true]{background:var(--blue)} .plswitch[aria-checked=true]::after{inset-inline-start:14px}
.toast.pltoast{grid-template-columns:auto minmax(0,1fr)}
.toast.pltoast .plth{display:flex;align-items:center;gap:7px;font-weight:600;margin-bottom:2px}
.toast.pltoast .plth small{color:var(--faint);font-weight:500}
.plprompt{width:520px;max-width:calc(100vw - 40px);background:var(--panel);border:1px solid var(--line);border-radius:12px;box-shadow:0 24px 60px rgba(0,0,0,.45);padding:18px 20px 16px;display:grid;gap:12px}
.plprompt .h{display:flex;gap:12px;align-items:center}
.plprompt .h h3{font:600 var(--fs-title)/1.2 var(--ui-font)}
.plprompt .h p{color:var(--muted);font-size:var(--fs-small);margin-top:3px}
.plprompt .lbl{font:600 var(--fs-small) var(--ui-font);color:var(--faint);text-transform:uppercase;letter-spacing:.05em}
.plprompt ul{list-style:none;padding:0;margin:0;display:grid;gap:7px}
.plprompt li{display:flex;gap:9px;align-items:flex-start;line-height:1.4}
.plprompt li svg{width:15px;height:15px;fill:var(--muted);flex:none;margin-top:1px}
.plprompt .sep{border-top:1px solid var(--line)}
.plprompt .f{display:flex;gap:8px;justify-content:flex-end;align-items:center}
.plprompt .f .grow{flex:1;color:var(--faint);font-size:var(--fs-small)}
.plcheck{width:440px;background:var(--panel);border:1px solid var(--line);border-radius:12px;box-shadow:0 24px 60px rgba(0,0,0,.45);padding:18px 20px 16px;display:grid;gap:12px}
.plcheck h3{font:600 var(--fs-head)/1.3 var(--ui-font)}
.plcheck .why{display:flex;gap:10px;align-items:flex-start;padding:10px 12px;border-radius:9px;border:1px solid var(--line);background:var(--raised)}
.plcheck .why.block{border-color:color-mix(in srgb,var(--red) 45%,var(--line))}
.plcheck .why.warn{border-color:color-mix(in srgb,var(--sun) 45%,var(--line))}
.plcheck .f{display:flex;gap:8px;justify-content:flex-end}
.plmodal{width:520px;max-width:calc(100vw - 40px);max-height:85vh;overflow:auto;background:var(--panel);border:1px solid var(--line);border-radius:12px;box-shadow:0 24px 60px rgba(0,0,0,.45);padding:18px 20px 16px;display:grid;gap:12px}
.plmodal .mh{display:flex;align-items:center;gap:10px}
.plmodal .mh h3{font:600 var(--fs-title)/1.2 var(--ui-font);margin:0}
.plmodal .mh small{display:block;color:var(--muted);font-size:var(--fs-small);margin-top:2px}
.plmodal .mh .x{margin-inline-start:auto}
.plmgr .who{display:flex;align-items:center;gap:10px}
.plmgr .who small{display:block;color:var(--faint);font-size:var(--fs-small)}
.plmgr tr.plclick{cursor:pointer}
.pltop{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:4px}
.plsearch{flex:1;min-width:180px;position:relative;display:flex;align-items:center}
.plsearch svg{position:absolute;inset-inline-start:10px;width:14px;height:14px;fill:var(--faint);pointer-events:none}
.plsearch input{width:100%;height:32px;padding:0 10px 0 30px;border-radius:8px;border:1px solid var(--line);background:var(--panel);color:var(--text);font:400 var(--fs) var(--ui-font)}
.plsearch input:focus{outline:none;border-color:var(--blue)}
.plsechd{display:flex;align-items:center;justify-content:space-between;margin:10px 0 4px}
.plsechd h4{font:600 var(--fs) var(--ui-font);color:var(--text);margin:0}
.plsechd span{font-size:var(--fs-small);color:var(--faint)}
.plyours{display:grid;gap:2px}
.plcard{display:flex;align-items:center;gap:12px;padding:10px 12px;border-radius:10px;cursor:pointer;transition:background .12s;border:1px solid transparent;text-align:start;background:transparent;width:100%}
.plcard:hover{background:var(--row-hover)}
.plcard .meta{min-width:0;flex:1;display:grid;gap:2px}
.plcard .name{font:600 var(--fs)/1.25 var(--ui-font);color:var(--text);display:flex;align-items:center;gap:6px}
.plcard .desc{font-size:var(--fs-small);color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.plcard .sub{font-size:var(--fs-small);color:var(--faint)}
.plcard .acts{display:inline-flex;align-items:center;gap:8px;flex:none}
.plgrid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:6px 14px}
@media (max-width:720px){.plgrid{grid-template-columns:1fr}}
.plset-sub{display:grid;gap:2px;padding-inline-start:18px;margin:2px 0 4px}
.plset-sub[hidden]{display:none}
.plset-sub button{font-size:var(--fs-small);padding-block:5px}
.plset-caret{margin-inline-start:4px;color:var(--faint);font-size:var(--fs-small)}
.plshots{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:10px;margin:4px 0 8px}
.plshot{border:1px solid var(--line);border-radius:10px;overflow:hidden;background:var(--panel);cursor:zoom-in;padding:0;display:block;width:100%}
.plshot img{display:block;width:100%;height:auto}
.pllightbox{max-width:min(92vw,960px);max-height:88vh;background:var(--panel);border:1px solid var(--line);border-radius:12px;overflow:hidden;box-shadow:0 24px 64px rgba(0,0,0,.55);display:grid}
.pllightbox img{display:block;max-width:100%;max-height:80vh;object-fit:contain}
.pllightbox .f{display:flex;justify-content:flex-end;padding:10px 14px;border-top:1px solid var(--line)}
.plchips{display:flex;gap:6px;flex-wrap:wrap;margin:4px 0 6px}
.plchips span{font-size:var(--fs-small);padding:3px 8px;border-radius:999px;border:1px solid var(--line);color:var(--muted);background:var(--panel)}
.pldetail-sec{margin-top:16px;padding-top:14px;border-top:1px solid var(--line)}
.pldetail-sec h4{font:600 var(--fs-small) var(--ui-font);text-transform:uppercase;letter-spacing:.05em;color:var(--faint);margin:0 0 8px}
.pldgrid{display:grid;grid-template-columns:minmax(0,1fr) 220px;gap:24px;align-items:start}
@media (max-width:780px){.pldgrid{grid-template-columns:1fr}}
.pldside{display:grid;gap:14px;font-size:var(--fs-small)}
.pldside .k{color:var(--faint);font-weight:600;margin-bottom:3px}
.pldside .v{color:var(--text);line-height:1.45}
.pldside a,.pldside button.lnk{color:var(--blue-light);background:none;border:0;padding:0;font:inherit;cursor:pointer;text-align:start;display:block;margin-top:3px}
.pldside button.lnk:hover{text-decoration:underline}
.plback{display:inline-flex;align-items:center;gap:6px;background:none;border:0;padding:0;color:var(--muted);font:500 var(--fs-small) var(--ui-font);cursor:pointer;margin-bottom:6px}
.plback:hover{color:var(--text)}
.plperms-inline{list-style:none;padding:0;margin:0;display:grid;gap:5px;color:var(--muted);font-size:var(--fs-small)}
.plperms-inline li{display:flex;align-items:center;gap:7px}
.plperms-inline li svg{width:13px;height:13px;fill:var(--faint);flex:none}
.plplaces{display:flex;gap:4px;flex-wrap:wrap}
.plplaces span{font:600 10.5px/1 var(--ui-font);padding:3px 5px;border-radius:4px;background:color-mix(in srgb,var(--text) 7%,transparent);color:var(--muted)}
.plerr{color:var(--red-text);font-size:var(--fs-small);margin-top:2px}
.pmk{display:inline-grid;place-items:center;flex:none;overflow:hidden;color:#fff;box-shadow:inset 0 0 0 1px rgba(255,255,255,.08)}
.pmk svg{fill:currentColor}
.shs{display:inline-flex;align-items:center;height:24px;margin-inline-start:-7px;border-radius:7px;max-width:calc(100% + 14px);min-width:0}
.shs .go,.shs .pick{display:inline-flex;align-items:center;gap:6px;height:24px;border:0;background:none;color:var(--muted);cursor:pointer;font:500 var(--fs) var(--ui-font)}
.shs .go{padding:0 3px 0 6px;border-radius:7px 0 0 7px;min-width:0;overflow:hidden;white-space:nowrap;gap:4px}
.shs .go .w{min-width:0;overflow:hidden;text-overflow:ellipsis}
.shs .go .n,.shs .go .marks,.shs .go .led{flex:none}
.shs .go .n{margin-inline-start:0}
/* Kiri's sized tables put "…" on a cell whose content passes its edge: the share button may use the cell's padding. */
table.sized td.col-share:has(.shs),td:has(>.shs){text-overflow:clip}
.shs .pick{width:24px;justify-content:center;border-radius:0 7px 7px 0;opacity:0;flex:none}
.shs .pick svg{width:10px;height:10px;transform:rotate(90deg);fill:currentColor}
tr:hover .shs .pick,.shs .pick.on,.shs.open .pick{opacity:1}
.shs:hover,.shs.open{background:color-mix(in srgb,var(--sun) 12%,transparent)}
.shs:hover .go,.shs:hover .pick,.shs.open .go,.shs.open .pick{color:var(--sun-text)}
.shs .pick:hover,.shs .pick.on{background:color-mix(in srgb,var(--sun) 16%,transparent)}
.shs .go>svg.i{width:13px;height:13px;fill:currentColor}
.shs .pmk{box-shadow:none}
.shs.live .go{color:var(--moss)}
.shs.wait .go{color:var(--sun-text)}
.shs .go .sh-spin{width:11px;height:11px}
.plpop .sh-spin{width:11px;height:11px}
.plpop .ln.wait{display:inline-flex;align-items:center;gap:6px;color:var(--sun-text);cursor:default}
.plpop .btn .sh-spin{margin-inline-end:6px}
.shs.live:hover,.shs.live.open{background:color-mix(in srgb,var(--moss) 13%,transparent)}
.shs.live:hover .go,.shs.live:hover .pick,.shs.live.open .go,.shs.live.open .pick{color:var(--moss)}
.shs.live .pick:hover,.shs.live .pick.on{background:color-mix(in srgb,var(--moss) 18%,transparent)}
.shs .led,.plpop .led{position:relative;width:6px;height:6px;border-radius:50%;background:var(--moss);flex:none}
.shs .led::after,.plpop .led::after{content:"";position:absolute;inset:0;border-radius:50%;background:var(--moss);animation:var(--beat)}
.shs .marks,.plpop .marks{display:inline-flex}
/* Kiri Share live in the cell: Kiri's own green globe, as its own cell shows it; plugin ways keep their tiles. */
.shs .marks{align-items:center}
.shs .marks>svg+.pmk,.shs .marks>.pmk+svg{margin-inline-start:2px}
.shs .marks>svg{width:13px;height:13px;flex:none;fill:currentColor}
.shs .marks .pmk+.pmk,.plpop .marks .pmk+.pmk{margin-inline-start:-4px;box-shadow:0 0 0 1.5px var(--bg)}
.plpop{position:fixed;z-index:8;width:372px;border-radius:12px;background:var(--raised);border:1px solid var(--line);box-shadow:0 18px 50px rgba(0,0,0,.55);overflow:visible;font:500 var(--fs) var(--ui-font);color:var(--text)}
.plpop .ph2{display:flex;align-items:center;gap:8px;padding:12px 14px 10px}
.plpop .ph2 .t{font-weight:650;font-size:var(--fs);flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.plpop .port{display:inline-flex;align-items:center;height:21px;padding:0 7px;border-radius:6px;background:var(--panel);border:1px solid var(--line);font:500 var(--fs-small) var(--mono-font);color:var(--text)}
.plpop .pdd{position:relative}
.plpop .port.dd{gap:5px;cursor:pointer;height:24px}
.plpop .port.dd svg{width:8px;height:8px;transform:rotate(90deg);fill:var(--faint)}
.plpop .port.dd:hover,.plpop .port.dd.on{border-color:var(--faint)}
/* The picker keeps the place it opened at; when the window is short its middle scrolls. */
.plpop:has(>.pbody){display:flex;flex-direction:column}
.plpop>.ph2,.plpop>.pf{flex:none}
.plpop>.pbody{flex:1 1 auto;min-height:0;overflow-y:auto;overscroll-behavior:contain}
.plpop .pmenu{position:absolute;right:0;top:28px;z-index:2;min-width:220px;padding:5px;border-radius:10px;background:var(--raised);border:1px solid var(--line);box-shadow:0 14px 40px rgba(0,0,0,.5)}
.plpop .pmenu button{display:flex;align-items:center;gap:8px;width:100%;height:28px;padding:0 9px;border:0;border-radius:6px;background:transparent;color:var(--text);font:500 var(--fs) var(--ui-font);text-align:start;cursor:pointer}
.plpop .pmenu button:hover{background:var(--blue);color:#fff}
.plpop .pmenu button:hover .in{color:#DCE8FF}
.plpop .pmenu .ck{width:12px;display:grid;place-items:center}
.plpop .pmenu .ck svg{width:11px;height:11px;fill:currentColor}
.plpop .pmenu .mono{font-family:var(--mono-font);font-size:var(--fs-mono)}
.plpop .pmenu .in{color:var(--faint);font-size:var(--fs-small)}
.plpop .pm-note{padding:6px 9px 3px;color:var(--faint);font-size:var(--fs-small);border-top:1px solid var(--line);margin-top:4px}
.plpop .optx .sh-dlg-pwrow .sh-pw-input{min-width:0}
.plpop .optx .l:has(.purl){align-items:flex-start}
.plpop .purl{min-width:0}
.plpop .purl .a{font:500 var(--fs-small) var(--mono-font);color:var(--text);overflow-wrap:anywhere;line-height:16px}
.plpop .purl .d{color:var(--muted);font-size:var(--fs-small);margin-top:1px}
.plpop .pl-pwnote{margin:0;padding-inline:2px;font-size:var(--fs-small);color:var(--muted)}
.plpop .optx .sh-pw{margin:0}
.plpop .opt{display:flex;gap:11px;align-items:flex-start;padding:9px 14px;cursor:pointer}
.plpop .opt:hover{background:rgba(255,255,255,.03)}
.plpop .opt .rd{width:14px;height:14px;border-radius:50%;border:1.5px solid var(--faint);margin-top:3px;flex:none}
.plpop .opt.on .rd{border:4px solid var(--blue)}
.plpop .opt .tx{flex:1;min-width:0}
.plpop .opt .t{font-weight:600;display:flex;align-items:center;gap:7px}
.plpop .opt .a{font:500 var(--fs-small) var(--mono-font);color:var(--text);margin-top:2px;overflow-wrap:anywhere}
.plpop .opt .a.lk{display:block;max-width:100%;padding:0;border:0;background:none;color:var(--blue-light);text-align:start;cursor:pointer}
.plpop .opt .a.lk:hover{text-decoration:underline}
.plpop .opt .d{color:var(--muted);font-size:var(--fs-small);margin-top:1px}
.plpop .opt.live{cursor:default;background:color-mix(in srgb,var(--moss) 7%,transparent)}
.plpop .opt.live .rd{border:0;display:grid;place-items:center}
.plpop .opt.live .rd .led{width:8px;height:8px}
.plpop .opt .tag{padding:1px 6px;border-radius:4px;background:color-mix(in srgb,var(--moss) 16%,transparent);color:var(--moss);font:600 10.5px var(--ui-font)}
.plpop .opt .up{margin-inline-start:auto;color:var(--faint);font-weight:500;font-size:var(--fs-small)}
.plpop .acts{display:flex;gap:2px;margin:5px 0 0 -7px}
.plpop .ln{display:inline-flex;align-items:center;gap:5px;height:22px;padding:0 7px;border:0;border-radius:5px;background:none;color:var(--muted);font:500 var(--fs-small) var(--ui-font);cursor:pointer}
.plpop .ln:hover{background:var(--panel);color:var(--text)}
.plpop .ln.red{color:var(--red-text)}
.plpop .ln svg{width:12px;height:12px;fill:currentColor}
.plpop .optx{padding:2px 14px 10px 39px;display:grid;gap:8px}
.plpop .optx .l{display:flex;align-items:center;gap:10px}
.plpop .optx .l>span{color:var(--muted);font-size:var(--fs-mono);width:60px;flex:none}
.plpop .optx.kv{grid-template-columns:max-content minmax(0,1fr);column-gap:12px;align-items:center}
.plpop .optx.kv .l{display:contents}
.plpop .optx.kv .l>span{width:auto}
.plpop .optx.kv .l:has(.purl)>span{align-self:start;line-height:16px}
.plpop .optx.kv .field{height:26px;min-width:0}
.plpop .optx.kv .seg{grid-row:auto;grid-column:auto;justify-self:start;overflow:visible}
.plpop .optx.kv .sw,.plpop .optx.kv select.field{justify-self:start}
.plpop .purl .d.warn{color:var(--sun-text)}
.plpop .sw{width:30px;height:18px;border-radius:9px;border:0;background:#3A424C;position:relative;cursor:pointer;flex:none;transition:background .15s}
.plpop .sw::after{content:"";position:absolute;top:2px;left:2px;width:14px;height:14px;border-radius:50%;background:#fff;transition:transform .15s}
.plpop .sw[aria-checked=true]{background:var(--blue)}
.plpop .sw[aria-checked=true]::after{transform:translateX(12px)}
.plpop .seg{display:inline-flex;padding:2px;border-radius:8px;background:var(--bg);border:1px solid var(--line);gap:2px}
.plpop .seg button{height:21px;padding:0 9px;border:0;border-radius:6px;background:transparent;color:var(--muted);font:600 var(--fs-small) var(--ui-font);cursor:pointer}
.plpop .seg button:hover{color:var(--text)}
.plpop .seg button.on{background:var(--raised);color:var(--text);box-shadow:inset 0 0 0 1px var(--line)}
.plpop .seg button:disabled{opacity:.45;cursor:default}
.plpop .sec{padding:8px 14px 2px;color:var(--faint);font:600 10.5px var(--ui-font);text-transform:uppercase;letter-spacing:.05em}
.plpop .more2{padding:8px 14px;color:var(--muted);font-size:var(--fs-mono);display:flex;align-items:center;gap:8px}
.plpop .lnk{border:0;background:none;padding:0;color:var(--blue-light);cursor:pointer;font:inherit;display:inline-flex;align-items:center;gap:3px}
.plpop .lnk:hover{text-decoration:underline}
.plpop .lnk svg{width:11px;height:11px;fill:currentColor}
.plpop .pf{display:flex;align-items:center;gap:8px;padding:10px 14px;background:rgba(0,0,0,.14);border-top:1px solid var(--line);border-radius:0 0 11px 11px}
.plpop .pf label{flex:1;display:flex;align-items:center;gap:7px;color:var(--muted);font-size:var(--fs-mono);cursor:pointer}
.plpop .chk{width:14px;height:14px;border-radius:4px;border:1.5px solid var(--faint);display:grid;place-items:center;flex:none}
.plpop .chk.on{background:var(--blue);border-color:var(--blue)}
.plpop .chk.on::after{content:"";width:7px;height:4px;border-left:2px solid #fff;border-bottom:2px solid #fff;transform:rotate(-45deg) translate(1px,-1px)}
.plpop .btn:disabled{opacity:.5;cursor:default}
.plpop .lv{padding:13px 14px 12px}
.plpop .lv+.lv{border-top:1px solid var(--line)}
.plpop .lv .h{display:flex;align-items:center;gap:8px;font-weight:650;font-size:var(--fs)}
.plpop .lv .h .sp{flex:1}
.plpop .lv .h .up{color:var(--faint);font-weight:500;font-size:var(--fs-small)}
.plpop .url{display:flex;align-items:center;gap:6px;margin-top:10px;height:32px;padding:0 5px 0 10px;border-radius:8px;background:var(--bg);border:1px solid var(--line)}
.plpop .url span{flex:1;min-width:0;font:500 var(--fs-mono) var(--mono-font);color:var(--text);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.plpop .ib{width:24px;height:24px;display:grid;place-items:center;border-radius:7px;border:0;background:transparent;color:var(--faint);cursor:pointer}
.plpop .ib:hover{background:var(--raised);color:var(--text)}
.plpop .ib svg{width:14px;height:14px;fill:currentColor}
.plpop dl.kv{display:grid;grid-template-columns:96px 1fr;gap:5px 10px;margin:11px 0 0;font-size:var(--fs-mono)}
.plpop dl.kv dt{color:var(--faint)}
.plpop dl.kv dd{margin:0;color:var(--text)}
.plpop .lv .btns{display:flex;gap:6px;margin-top:12px}
.plpop .lv .btns .sp{flex:1}
.plpop .btns .btn svg,.plpop .more2 .btn svg{width:13px;height:13px;fill:currentColor;margin-inline-end:5px}
.menu .pl-shlbl{padding:6px 10px 2px;color:var(--faint);font:600 10.5px var(--ui-font);text-transform:uppercase;letter-spacing:.04em}
.menu button.pl-shitem{display:flex;align-items:center;gap:8px}
.menu button.pl-shitem svg.i{width:14px;height:14px;fill:currentColor}
.menu button.pl-shitem small{margin-inline-start:auto;color:var(--faint);font-size:var(--fs-small);padding-inline-start:14px}
/* Plugins page and plugin page (design: plugins-page-and-settings) */
.settings-body > .pane.plx{max-width:760px;gap:18px}
.settings-body > .pane.plx.wide{max-width:900px}
.plx-ph{display:flex;align-items:center;justify-content:space-between;gap:10px}
.plx-ph .plx-ttl{display:flex;align-items:center;gap:6px}
.plx-beta{display:flex;align-items:center;gap:10px;padding:10px 12px;border-radius:8px;border:1px solid color-mix(in srgb, var(--sun) 35%, var(--line));background:color-mix(in srgb, var(--sun) 8%, var(--panel));color:var(--muted);font-size:var(--fs-small);line-height:1.45}
.plx-beta b{color:var(--sun-text);font-weight:600}
.plx-beta .link{display:inline;padding:0;border:0;background:none;color:var(--blue-light);font:inherit;cursor:pointer;text-decoration:none}
.plx-beta .link:hover{text-decoration:underline}
.plx-more{width:26px;height:26px;border:0;border-radius:6px;background:none;color:var(--faint);font:600 var(--fs-head)/1 var(--ui-font);cursor:pointer;flex:none}
.plx-more:hover{background:var(--row-hover);color:var(--text)}
.plx .pltop{margin:0}
.plx .plsearch svg{fill:none;color:var(--faint)}
.plx-seg{display:inline-flex;padding:2px;gap:2px;border:1px solid var(--line);border-radius:8px;background:var(--panel)}
.plx-seg button{height:26px;padding:0 11px;border:0;border-radius:6px;background:none;color:var(--muted);font:500 var(--fs) var(--ui-font);cursor:pointer;white-space:nowrap}
.plx-seg button:hover{color:var(--text)}
.plx-seg button[aria-pressed=true]{background:var(--raised);color:var(--text);box-shadow:inset 0 0 0 1px var(--line)}
.plx .btn svg.i{width:13px;height:13px;fill:currentColor;flex:none}
.plx .btn{display:inline-flex;align-items:center;gap:6px;cursor:pointer}
.plx .btn[disabled]{opacity:.55;cursor:default}
.plx .btn svg.dd{width:10px;height:10px;transform:rotate(90deg)}
.plx-icon{width:32px;padding:0;justify-content:center;height:32px}
.plx .pltop .btn.primary{height:32px}
.plx-sec{display:grid;gap:8px}
.plx-sech{display:flex;align-items:center;justify-content:space-between;gap:10px}
.plx-sech h4{font:600 var(--fs)/1.3 var(--ui-font);color:var(--text);display:flex;align-items:baseline;gap:7px}
.plx-sech h4 span{color:var(--faint);font-weight:500}
.plx-sech .all{display:inline-flex;align-items:center;gap:4px;border:0;background:none;padding:0;color:var(--muted);font:500 var(--fs-small) var(--ui-font);cursor:pointer}
.plx-sech .all:hover{color:var(--text)}
.plx svg.fwd{width:10px;height:10px;fill:currentColor}
.plx svg.back{width:10px;height:10px;fill:currentColor;transform:rotate(180deg)}
[dir=rtl] .plx svg.fwd{transform:rotate(180deg)} [dir=rtl] .plx svg.back{transform:none}
.plx-yours{display:grid}
.plx-row{display:flex;align-items:center;gap:12px;padding:9px 8px;margin-inline:-8px;border-radius:8px;cursor:pointer;min-width:0;position:relative}
.plx-row + .plx-row::before{content:"";position:absolute;top:0;inset-inline:50px 8px;border-top:1px solid var(--line)}
.plx-row:hover{background:var(--row-hover)}
.plx-row .meta,.plx-cat .meta{min-width:0;flex:1;display:grid;gap:3px}
.plx .nm{display:flex;align-items:center;gap:5px;font:600 var(--fs)/1.3 var(--ui-font);color:var(--text);min-width:0}
.plx .nm>span:first-child,.plx-name{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.plx-name{border:0;background:none;padding:0;font:inherit;color:inherit;cursor:pointer;min-width:0;text-align:start}
.plx-name:focus-visible{outline:2px solid var(--blue);outline-offset:2px;border-radius:3px}
.plx-vf{display:inline-flex;align-items:center;gap:4px;flex:none;white-space:nowrap;padding:3px 8px 3px 6px;border-radius:999px;color:var(--moss-text);background:color-mix(in srgb,var(--moss) 10%,transparent);font:500 var(--fs-small)/1 var(--ui-font)} .plx-vf svg{width:13px;height:13px;fill:currentColor;flex:none}
.plx-vf.own{padding:3px 8px;color:var(--muted);background:color-mix(in srgb,var(--muted) 12%,transparent)}
.plx .sub{display:flex;align-items:center;gap:6px;min-width:0;color:var(--muted);font:400 var(--fs-small)/1.4 var(--ui-font);white-space:nowrap;overflow:hidden}
.plx .sub i{font-style:normal;color:var(--faint)}
.plx .sub>span{overflow:hidden;text-overflow:ellipsis}
.plx-row .st{display:inline-flex;align-items:center;gap:6px;max-width:42%;color:var(--muted);font:400 var(--fs-small) var(--ui-font);white-space:nowrap;flex:none}
.plx-row .st>span:last-child{overflow:hidden;text-overflow:ellipsis}
.plx-row .st.warning{color:var(--sun-text)} .plx-row .st.bad{color:var(--red-text)}
.plx-dot{width:7px;height:7px;border-radius:50%;background:var(--faint);display:inline-block;flex:none}
.plx-dot.good{background:var(--moss)} .plx-dot.warning{background:var(--sun)} .plx-dot.bad{background:var(--red)} .plx-dot.info{background:var(--blue)}
.plx-yfoot{padding-inline-start:42px}
.plx-yfoot button{border:0;background:none;padding:0;color:var(--muted);font:400 var(--fs-small) var(--ui-font);cursor:pointer;text-align:start}
.plx-yfoot button:hover{color:var(--text);text-decoration:underline}
.plx-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:2px 24px}
.plx-cat{display:flex;align-items:flex-start;gap:12px;padding:10px 8px;margin-inline:-8px;border-radius:8px;cursor:pointer;min-width:0}
.plx-cat:hover{background:var(--row-hover)}
.plx-cat .ds{color:var(--muted);font:400 var(--fs-small)/1.4 var(--ui-font);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.plx-cat .why{display:inline-flex;align-items:center;gap:5px;color:var(--blue-light)}
.plx-cat .why svg{width:12px;height:12px;fill:currentColor;flex:none}
.plx-none{padding:32px 0;text-align:center;color:var(--muted);font:400 var(--fs) var(--ui-font)}
@media (max-width:760px){.plx-grid{grid-template-columns:minmax(0,1fr)}}
.plx .plback{margin-bottom:10px}
.plx-dhead{display:flex;align-items:center;gap:14px;min-width:0;flex-wrap:wrap}
.plx-dhead .hd{min-width:0;flex:1 1 180px;display:grid;gap:4px}
.plx-dhead h3{display:flex;align-items:center;gap:6px;font:600 var(--fs-title)/1.2 var(--ui-font);margin:0;min-width:0}
.plx-dhead h3>span:first-child{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.plx-dhead h3 .plx-vf svg{width:15px;height:15px}
.plx-dhead .r{display:flex;align-items:center;gap:10px;flex:none}
.plx-pill{display:inline-flex;align-items:center;gap:6px;height:26px;padding:0 10px;border:1px solid var(--line);border-radius:7px;color:var(--muted);font:500 var(--fs-small) var(--ui-font);white-space:nowrap}
.plx-banner{display:flex;align-items:center;gap:10px;padding:9px 12px;border-radius:9px;border:1px solid color-mix(in srgb,var(--sun) 45%,var(--line));background:color-mix(in srgb,var(--sun) 8%,transparent);color:var(--text);font:400 var(--fs) var(--ui-font)}
.plx-banner.bad{border-color:color-mix(in srgb,var(--red) 45%,var(--line));background:color-mix(in srgb,var(--red) 8%,transparent)}
.plx-banner svg{width:15px;height:15px;fill:var(--sun-text);flex:none} .plx-banner.bad svg{fill:var(--red-text)}
.plx-banner span{flex:1;min-width:0}
.plx-tabs{display:flex;gap:20px;box-shadow:inset 0 -1px 0 var(--line);overflow-x:auto;overflow-y:hidden}
.plx-tabs button{display:inline-flex;align-items:center;gap:6px;height:32px;padding:0;border:0;border-bottom:2px solid transparent;background:none;color:var(--muted);font:500 var(--fs) var(--ui-font);cursor:pointer}
.plx-tabs button:hover{color:var(--text)}
.plx-tabs button.on{color:var(--text);border-bottom-color:var(--blue)}
.plx-tabs .n{color:var(--faint);font-variant-numeric:tabular-nums}
.plx-tabs .wd{width:6px;height:6px;border-radius:50%;background:var(--sun)}
.plx-set{display:grid;gap:8px;position:relative}
.plx-gt{display:flex;align-items:baseline;gap:10px;margin-top:12px}
.plx-set>.plx-gt:first-child,.plx-ov .plx-gt:first-child{margin-top:0}
.plx-gt h5{font:600 var(--fs)/1.3 var(--ui-font);color:var(--text);margin:0}
.plx-gt span{color:var(--faint);font:400 var(--fs-small) var(--ui-font)}
.plx-box{border:1px solid var(--line);border-radius:10px;background:var(--panel);min-width:0}
.plx-frow{display:flex;align-items:center;gap:10px 14px;padding:12px 14px;min-width:0;flex-wrap:wrap}
.plx-frow + .plx-frow,.plx-acct + .plx-frow,.plx-perm + .plx-perm{border-top:1px solid var(--line)}
.plx-frow.sub{padding-inline-start:28px}
.plx-frow .lab{min-width:0;flex:1 1 200px;display:grid;gap:3px}
.plx-perm>div{min-width:0;flex:1;display:grid;gap:3px}
.plx-frow .t,.plx-perm .t,.plx-acct .t,.plx-adds .t{display:flex;align-items:center;gap:7px;font:500 var(--fs)/1.35 var(--ui-font);color:var(--text)}
.plx-frow .d,.plx-perm .d,.plx-acct .d,.plx-adds .d{color:var(--muted);font:400 var(--fs-small)/1.45 var(--ui-font)}
.plx-frow .ctl{display:flex;align-items:center;gap:8px;flex:none;max-width:100%;flex-wrap:wrap}
.plx-frow .ctl .field{max-width:100%}
.plx-val{max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--text);font:400 var(--fs) var(--ui-font)}
.plx-val.m{font-family:var(--mono-font,ui-monospace,monospace);font-size:var(--fs-mono)}
.plx select.field{height:32px;padding:0 8px;border-radius:9px;border:1px solid var(--line);background:var(--panel);color:var(--text);font:400 var(--fs) var(--ui-font)}
.plx .field.mono{font-family:var(--mono-font,ui-monospace,monospace);font-size:var(--fs-mono)}
.plx-frow .lnk,.plx-connect .lnk,.plx-facts .lnk{display:inline-flex;align-items:center;gap:3px}
.plx .lnk svg{width:11px;height:11px;fill:currentColor}
.plx-pico{width:26px;height:26px;border-radius:7px;display:grid;place-items:center;background:var(--raised);color:var(--muted);flex:none}
.plx-pico svg{width:14px;height:14px;fill:currentColor}
.plx-secret{display:inline-flex;align-items:center;gap:10px;height:32px;padding:0 11px;border:1px solid var(--line);border-radius:9px;color:var(--muted);letter-spacing:.12em}
.plx-secret .kc{display:inline-flex;align-items:center;gap:4px;letter-spacing:0;color:var(--moss-text);font:500 var(--fs-small) var(--ui-font)}
.plx-secret .kc svg{width:12px;height:12px;fill:currentColor}
.plx-acct{display:flex;align-items:center;gap:12px;padding:14px}
.plx-acct .who{min-width:0;flex:1;display:grid;gap:3px}
.plx-acct .d{display:flex;align-items:center;gap:6px}
.plx-connect{display:flex;align-items:flex-start;gap:14px;padding:16px}
.plx-connect>div{min-width:0;flex:1;display:grid;gap:8px}
.plx-connect h6{font:600 var(--fs-head)/1.3 var(--ui-font);margin:0;color:var(--text)}
.plx-connect p{margin:0;color:var(--muted);font:400 var(--fs)/1.5 var(--ui-font)}
.plx-connect .form{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.plx-connect .form .field{flex:1;min-width:0;max-width:320px}
.plx-connect .form .btn{height:32px}
.plx-connect .foot{color:var(--muted);font:400 var(--fs-small) var(--ui-font)}
.plx-danger .btn.danger svg{fill:currentColor}
.plx-saving{color:var(--muted);font:500 11px var(--ui-font);margin-inline-start:7px}
.plx-perm{display:flex;align-items:flex-start;gap:12px;padding:12px 14px}
.plx-perm>.t{flex:1;min-height:26px}
.plx-ov{display:grid;grid-template-columns:minmax(0,1fr) 200px;gap:28px}
.plx-ov>div:first-child{display:grid;gap:10px;align-content:start;min-width:0}
.plx-ov .lead{margin:0;color:var(--text);font:400 var(--fs-head)/1.5 var(--ui-font)}
.plx-adds{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
.plx-adds .addc{display:flex;gap:10px;align-items:flex-start;padding:10px 12px;border:1px solid var(--line);border-radius:10px;min-width:0}
.plx-adds .addc>div{min-width:0;display:grid;gap:2px}
.plx-facts{display:grid;gap:14px;align-content:start}
.plx-facts .k{color:var(--faint);font:500 var(--fs-small) var(--ui-font);margin-bottom:3px}
.plx-facts .v{color:var(--text);font:400 var(--fs)/1.45 var(--ui-font);overflow-wrap:anywhere}
.plx-facts small{display:block;color:var(--muted);font-size:var(--fs-small)}
@media (max-width:820px){.plx-ov{grid-template-columns:minmax(0,1fr)}.plx-adds{grid-template-columns:minmax(0,1fr)}}
.plx-atool{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.plx-atool .sp{flex:1} .plx-atool .hint{color:var(--faint);font:400 var(--fs-small) var(--ui-font)}
.plx-actwrap{overflow-x:auto;min-width:0}
.plx-act{width:100%;min-width:560px;border-collapse:collapse;table-layout:fixed}
.plx-act th{text-align:start;padding:6px 8px;color:var(--faint);font:500 var(--fs-small) var(--ui-font);border-bottom:1px solid var(--line)}
.plx-act td{padding:7px 8px;border-bottom:1px solid var(--line);color:var(--muted);font:400 var(--fs) var(--ui-font);vertical-align:top;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.plx-act td.w{white-space:normal;overflow-wrap:anywhere}
.plx-act .m{font-family:var(--mono-font,ui-monospace,monospace);font-size:var(--fs-mono)} .plx-act .k{color:var(--text)}
.plx-actfoot{position:sticky;bottom:0;display:flex;align-items:center;gap:12px;flex-wrap:wrap;padding:10px 8px;background:var(--bg);border-top:1px solid var(--line);color:var(--faint);font:400 var(--fs-small) var(--ui-font)}
.plx-actfoot .sp{flex:1} .plx-actfoot .pager{display:flex;align-items:center;gap:4px} .plx-actfoot .gap{padding:0 2px}
.plx-actfoot .pg{min-width:26px;height:24px;padding:0 6px;border:1px solid transparent;border-radius:6px;background:none;color:var(--muted);font:500 var(--fs-small) var(--ui-font);font-variant-numeric:tabular-nums;cursor:pointer}
.plx-actfoot .pg:hover{background:var(--row-hover);color:var(--text)} .plx-actfoot .pg[aria-current]{border-color:var(--line);background:var(--row-hover);color:var(--text)}
.plx-actfoot .size{display:flex;align-items:center;gap:6px}
.plx-actfoot select{height:24px;padding:0 4px;border:1px solid var(--line);border-radius:6px;background:transparent;color:var(--text);font:inherit;cursor:pointer}
.pllog-more{justify-self:start;margin-bottom:4px}
.plx-act .r{text-align:end}
`;
document.head.append(css);

/* ---------- Marks & wildcards ---------- */
const PL_ICONS = {
  "shield-ban": `<path d="M12 2 4 5v6c0 5 3.5 9.4 8 11 4.5-1.6 8-6 8-11V5l-8-3Z"/><path d="m9 9 6 6"/>`,
  pulse: `<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>`,
  database: `<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.7 4 3 9 3s9-1.3 9-3V5"/><path d="M3 12c0 1.7 4 3 9 3s9-1.3 9-3"/>`,
  globe: `<circle cx="12" cy="12" r="9"/><path d="M2 12h20"/><path d="M12 3a14 14 0 0 1 0 18 14 14 0 0 1 0-18"/>`,
  bolt: `<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>`,
  plug: `<path d="M12 22v-5"/><path d="M9 8V2"/><path d="M15 8V2"/><path d="M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8Z"/>`,
};

function plMark(p, size = 16) {
  const m = p?.mark || {};
  const col = /^#[0-9a-f]{6}$/i.test(String(m.colour || "")) ? m.colour : "#5E6773";
  const safeSvg = typeof m.svg === "string" && /^<path d="[MmLlHhVvCcSsQqTtAaZz0-9.,\-+eE ]+"\/>$/.test(m.svg);
  const inner = safeSvg
    ? `<svg viewBox="${plEsc(m.vb || "0 0 24 24")}" aria-hidden="true">${m.svg}</svg>`
    : m.icon && PL_ICONS[m.icon]
      ? `<svg class="stroke" viewBox="0 0 24 24" aria-hidden="true">${PL_ICONS[m.icon]}</svg>`
      : m.icon && PH[m.icon]
        ? `<svg viewBox="0 0 256 256" aria-hidden="true"><path d="${PH[m.icon]}"/></svg>`
        : `<b>${plEsc((m.letters || (p?.name || "P").slice(0, 2)).slice(0, 2))}</b>`;
  return `<span class="plmark" style="--pc:${col};--ps:${size}px" title="${plEsc(p?.name || "")}">${inner}</span>`;
}

// Linear-time case-insensitive wildcard match (no regexes, immune to ReDoS / unescaped '?').
function globMatch(pat, text) {
  if (!pat) return true;
  const p = String(pat).toLowerCase(), s = String(text || "").toLowerCase();
  let pi = 0, si = 0, star = -1, match = 0;
  while (si < s.length) {
    if (pi < p.length && p[pi] === s[si]) { pi++; si++; }
    else if (pi < p.length && p[pi] === "*") { star = pi++; match = si; }
    else if (star !== -1) { pi = star + 1; si = ++match; }
    else return false;
  }
  while (pi < p.length && p[pi] === "*") pi++;
  return pi === p.length;
}

function matchesWhen(when, kind, target) {
  if (!when) return true;
  if (when.image && !globMatch(when.image, target?.Image || target?.image || target?.ref || "")) return false;
  if (when.name && !globMatch(when.name, kind === "container" ? cname(target) : (target?.name || target?.ref || ""))) return false;
  if (when.state && !globMatch(when.state, target?.State || target?.state || "")) return false;
  if (when.label) {
    const labels = target?.Labels || target?.labels || {};
    const eq = when.label.indexOf("=");
    if (eq >= 0) {
      const k = when.label.slice(0, eq), v = when.label.slice(eq + 1);
      if (!globMatch(v, labels[k] ?? "")) return false;
    } else if (!(when.label in labels)) return false;
  }
  return true;
}

function toTargetPayload(kind, target) {
  if (kind === "container" && target) {
    return {
      kind: "container",
      id: target.Id || target.id || "",
      name: cname(target),
      image: target.Image || target.image || "",
      state: target.State || target.state || "",
      labels: target.Labels || target.labels || {},
      ports: (target.Ports || []).map((x) => ({ public: x.PublicPort || 0, private: x.PrivatePort || 0, type: x.Type || "tcp" })),
      project: target.Labels?.["com.docker.compose.project"] || "",
    };
  }
  if (kind === "compose-project") {
    const services = (ui.containers || [])
      .filter((c) => c.Labels?.["com.docker.compose.project"] === target?.name)
      .map((c) => c.Labels?.["com.docker.compose.service"] || cname(c));
    return { kind: "compose-project", name: target?.name || "", services: [...new Set(services)] };
  }
  if (kind === "image") {
    return { kind: "image", id: target?.Id || target?.id || "", ref: target?.ref || target?.name || "", size: target?.Size || target?.size || 0 };
  }
  if (["volume", "network", "build", "pod", "service"].includes(kind) && target) {
    return { kind, id: target.id || target.Id || target.name || "", name: target.name || target.id || "" };
  }
  return null;
}

/* ---------- Host bridge (send / job) ---------- */
function sendPlugin(action, id = "", value = {}) {
  send("plugin", { action, id, value });
}

function callJob(pluginId, job) {
  const req = `r${P.reqSeq++}`;
  return new Promise((resolve, reject) => {
    P.pending.set(req, { resolve, reject });
    sendPlugin("job", pluginId, { ...job, req });
    setTimeout(() => {
      if (P.pending.has(req)) {
        P.pending.delete(req);
        reject(new Error("Plugin timed out"));
      }
    }, 62000);
  });
}

function cachedJob(key, pluginId, job) {
  const hit = P.cache.get(key);
  if (hit) return hit;
  const entry = { state: "loading", data: null, error: "" };
  P.cache.set(key, entry);
  callJob(pluginId, job).then(
    (res) => { entry.state = "ok"; entry.data = res; render(); },
    (err) => { entry.state = "err"; entry.error = String(err?.message || err || "Failed"); render(); }
  );
  return entry;
}

function invalidateCache(prefix) {
  if (!prefix) { P.cache.clear(); return; }
  for (const k of [...P.cache.keys()]) {
    if (k.startsWith(prefix)) P.cache.delete(k);
  }
}

/* ---------- Blocks renderer (api/plugins.md §3) ---------- */
function renderCell(c, p) {
  if (c == null) return "";
  if (typeof c !== "object") return plEsc(c);
  if (c.badge != null) return `<span class="plbadge ${TONE[c.tone] || ""}">${plEsc(c.badge)}</span>`;
  if (c.mono != null) return `<span class="mono">${plEsc(c.mono)}</span>`;
  if (c.link != null) return `<button class="link" data-plgo="${plEsc(c.go || "")}" data-plowner="${plEsc(p?.id || "")}">${plEsc(c.link)}</button>`;
  if (c.muted != null) return `<span class="muted">${plEsc(c.muted)}</span>`;
  if (c.text != null) return `<b>${plEsc(c.text)}</b>${c.sub ? `<div class="muted" style="font-size:var(--fs-small)">${plEsc(c.sub)}</div>` : ""}`;
  return "";
}

function settingVisible(f, vals) {
  if (!f.when || typeof f.when !== "object") return true;
  return Object.entries(f.when).every(([k, want]) => String(vals[k] ?? "") === String(want ?? ""));
}

// A field of a form a plugin draws on its page. Never a secret: a plugin can't ask for one there.
function renderField(f, errMsg) {
  const k = plEsc(f.key);
  let ctl = "";
  if (f.type === "switch") {
    ctl = `<button type="button" class="plswitch" role="switch" aria-checked="${f.value ? "true" : "false"}" data-plfield="${k}" data-plswitch></button>`;
  } else if (f.type === "choice" && f.style === "segmented") {
    ctl = `<div class="seg" role="radiogroup" data-plseg="${k}"><input type="hidden" data-plfield="${k}" value="${plEsc(f.value ?? "")}">${(f.choices || []).map((c) => `<button type="button" class="${c === f.value ? "on" : ""}" data-plsegopt="${plEsc(c)}">${plEsc(c)}</button>`).join("")}</div>`;
  } else if (f.type === "choice") {
    ctl = `<select class="field" data-plfield="${k}" style="height:32px;border-radius:9px;border:1px solid var(--line);background:var(--panel);color:var(--text);padding:0 8px">${(f.choices || []).map((c) => `<option value="${plEsc(c)}" ${c === f.value ? "selected" : ""}>${plEsc(c)}</option>`).join("")}</select>`;
  } else {
    const t = f.type === "number" ? "number" : f.type === "url" ? "url" : "text";
    ctl = `<input class="field" type="${t}" data-plfield="${k}" value="${plEsc(f.value ?? "")}" style="width:${f.type === "number" ? 96 : 260}px">`;
  }
  const whenAttr = f.when && Object.keys(f.when).length ? ` data-plwhen="${plEsc(JSON.stringify(f.when))}"` : "";
  return `<div class="pref"${whenAttr}><span class="t">${plEsc(f.label)}</span><span class="d">${plEsc(f.help || "")}${errMsg ? `<div class="plerr">${plEsc(errMsg)}</div>` : ""}</span>${ctl}</div>`;
}

function renderBlocks(list, p) {
  return (list || []).map((b) => {
    if (!b || typeof b !== "object") return "";
    if (b.h) return `<h3 class="plh">${plEsc(b.h)}${b.sub ? `<small>${plEsc(b.sub)}</small>` : ""}</h3>`;
    if (b.text) return `<p class="pltext">${plEsc(b.text)}</p>`;
    if (b.notice) {
      return `<div class="plnotice ${TONE[b.tone] || ""}"><span>${plEsc(b.notice)}</span>${b.button ? `<button class="btn sm" data-plgo="${plEsc(b.button.go || "")}" data-plowner="${plEsc(p?.id || "")}">${plEsc(b.button.label)}</button>` : ""}</div>`;
    }
    if (Array.isArray(b.tiles) && b.tiles.length) {
      const items = b.tiles.slice(0, 4);
      return `<div class="pltiles" style="--n:${items.length}">${items.map((t) => `<div class="scard"><span class="k">${plEsc(t.k)}</span><b class="num ${TONE[t.tone] || ""}">${plEsc(t.v)}</b>${t.sub ? `<span class="sub">${plEsc(t.sub)}</span>` : ""}</div>`).join("")}</div>`;
    }
    if (Array.isArray(b.facts) && b.facts.length) {
      return `<dl class="dfacts">${b.facts.slice(0, 24).map(([k, v]) => `<div><dt>${plEsc(k)}</dt><dd>${typeof v === "object" ? renderCell(v, p) : plEsc(v)}</dd></div>`).join("")}</dl>`;
    }
    if (b.table) {
      const t = b.table, cols = (t.cols || []).slice(0, 8), rows = (t.rows || []).slice(0, 500), right = t.right || [];
      if (!rows.length && t.empty) return `<p class="pltext">${plEsc(t.empty)}</p>`;
      const hasMenu = rows.some((r) => Array.isArray(r.menu) && r.menu.length);
      return `<table class="pltable"><thead><tr>${cols.map((c, i) => `<th class="${right.includes(i) ? "ra" : ""}">${plEsc(c)}</th>`).join("")}${hasMenu ? `<th class="ra"></th>` : ""}</tr></thead><tbody>${rows.map((r, ri) => {
        const cells = Array.isArray(r) ? r : (r.cells || []);
        const menu = Array.isArray(r.menu) ? r.menu : [];
        return `<tr>${cells.slice(0, cols.length).map((c, i) => `<td class="${right.includes(i) ? "ra num" : ""}">${renderCell(c, p)}</td>`).join("")}${hasMenu ? `<td class="ra">${menu.length ? `<button class="btn sm more" data-plrowmenu="${plEsc(p?.id || "")}" data-plmenujson="${plEsc(JSON.stringify(menu))}" aria-label="More">⋯</button>` : ""}</td>` : ""}</tr>`;
      }).join("")}</tbody></table>`;
    }
    if (Array.isArray(b.log)) {
      const lines = b.log.slice(-2000);
      const lkey = `${p?.id || ""}:${lines.length}:${String(lines[lines.length - 1] || "").slice(0, 32)}`;
      const cap = P.logLimit[lkey] || 50;
      const hidden = Math.max(0, lines.length - cap);
      const shown = hidden ? lines.slice(-cap) : lines;
      const moreBtn = hidden ? `<button type="button" class="btn sm pllog-more" data-pllogmore="${plEsc(lkey)}">Show ${Math.min(50, hidden)} older lines (${hidden} hidden)</button>` : "";
      return `<div class="pllog" role="log">${moreBtn}${shown.map((l) => {
        const s = String(l), cls = /ERROR|FATAL|panic/.test(s) ? "le" : /WARN/.test(s) ? "lw" : "";
        return `<div class="${cls}">${plEsc(s)}</div>`;
      }).join("")}${b.follow ? `<div class="follow">● Following</div>` : ""}</div>`;
    }
    if (Array.isArray(b.buttons)) {
      return `<div class="plbtns">${b.buttons.slice(0, 3).map((x) => `<button class="btn sm ${x.primary ? "primary" : ""}" data-plgo="${plEsc(x.go || "")}" data-plask="${plEsc(x.ask || "")}" data-plowner="${plEsc(p?.id || "")}">${plEsc(x.label)}</button>`).join("")}</div>`;
    }
    if (b.form) {
      const f = b.form;
      return `<form class="plform" data-plform="${plEsc(f.id || "")}" data-plowner="${plEsc(p?.id || "")}">${(f.fields || []).map((fld) => renderField(fld)).join("")}<div class="fsub"><button type="submit" class="btn sm primary">${plEsc(f.submit || "Save")}</button></div></form>`;
    }
    if (b.empty) {
      return `<div class="plempty">${plMark(p, 36)}<h3>${plEsc(b.empty.title)}</h3>${b.empty.text ? `<p>${plEsc(b.empty.text)}</p>` : ""}${b.empty.button ? `<button class="btn primary" data-plgo="${plEsc(b.empty.button.go || "")}" data-plowner="${plEsc(p?.id || "")}">${plEsc(b.empty.button.label)}</button>` : ""}</div>`;
    }
    if (Array.isArray(b.cols)) {
      return `<div class="plcols">${b.cols.slice(0, 2).map((col) => `<div>${renderBlocks(col, p)}</div>`).join("")}</div>`;
    }
    return "";
  }).join("");
}

/* ---------- A: Status bar notes ---------- */
function renderStatusNotes() {
  const sb = $("statusbar");
  if (!sb) return;
  sb.querySelectorAll(".plnote, .plmore, .plnsep").forEach((e) => e.remove());
  const notes = enabled().filter((p) => p.places?.status && p.status && p.status.text && !P.hidden.has(p.id + ":note"));
  if (!notes.length) return;
  const vm = [...sb.querySelectorAll(".item")].find((x) => x.querySelector("i.dot"));
  const shown = notes.slice(0, notes.length > 3 ? 2 : 3), more = notes.length - shown.length;
  const html = shown.map((p) => {
    const s = p.status;
    return `<button class="item plnote ${TONE[s.tone] || ""}" data-plnote="${plEsc(p.id)}" title="${plEsc(p.name)}: ${plEsc(s.text)}">${plMark(p, 15)}<span>${plEsc(s.text.slice(0, 24))}</span></button><span class="sep plnsep">·</span>`;
  }).join("") + (more ? `<button class="item plmore" data-plnotemore title="${more} more plugin notes">+${more}</button><span class="sep plnsep">·</span>` : "");
  const tmp = document.createElement("template");
  tmp.innerHTML = html;
  sb.insertBefore(tmp.content, vm || null);
}

function openNotePanel(anchor, plugins) {
  closePanel();
  const el = document.createElement("div");
  el.className = "plpanel";
  el.setAttribute("role", "dialog");
  el.innerHTML = plugins.map((p) => {
    const s = p.status || {};
    const lines = s.lines?.length ? s.lines.slice(0, 5) : [{ text: s.text || "", tone: s.tone || "plain" }];
    return `<div class="ph">${plMark(p, 18)}<span>${plEsc(p.name)}</span><small>${plEsc(p.publisher || "local")}</small></div>
      <ul>${lines.map((l) => `<li class="${TONE[l.tone] || ""}">${plEsc(l.text || "")}</li>`).join("")}</ul>
      ${s.buttons?.length ? `<div class="pb">${s.buttons.slice(0, 2).map((b, i) => `<button class="btn sm ${i === s.buttons.length - 1 ? "primary" : ""}" data-plgo="${plEsc(b.go)}" data-plowner="${plEsc(p.id)}">${plEsc(b.label)}</button>`).join("")}</div>` : ""}`;
  }).join(`<div class="plsep" style="height:1px;background:var(--line)"></div>`) + (plugins.length === 1
    ? `<div class="pfoot"><span>${plEsc(plugins[0].status?.text || "")}</span><div class="pa"><button type="button" data-plhide="${plEsc(plugins[0].id)}:note" data-plclose>Hide</button><button type="button" data-plopen="${plEsc(plugins[0].id)}" data-plclose>Settings</button></div></div>`
    : `<div class="pfoot"><span>Right-click a note to hide it.</span></div>`);
  document.body.append(el);
  const r = anchor.getBoundingClientRect();
  const w = el.offsetWidth || 300;
  const h = el.offsetHeight || 120;
  el.style.left = `${Math.max(8, Math.min(r.right - w, innerWidth - w - 8))}px`;
  el.style.top = `${Math.max(8, r.top - h - 8)}px`;
  P.panel = el;
}

function closePanel() {
  P.panel?.remove();
  P.panel = null;
}

function savePinned() {
  try { localStorage.setItem("kiri.pl.pinned", JSON.stringify([...P.pinned])); } catch {}
}

/* ---------- Sidebar: opt-in only (no PLUGINS section; individual pinned rows only) ---------- */
function renderSidebar() {
  document.querySelectorAll(".plside").forEach((e) => e.remove());

  // If any share-provider plugin is enabled, ensure Share is reachable in the sidebar.
  const shareProviders = shareProvs();
  const shareBtn = document.querySelector('aside nav button[data-view="share"]');
  if (shareBtn && shareProviders.length) shareBtn.classList.remove("shareonly");

  // Only plugins the user explicitly pinned ("Show in sidebar") appear in the Kiri nav,
  // with no separate PLUGINS section header.
  const pinned = enabled().filter((p) => P.pinned.has(p.id) && (p.places?.page || p.places?.section));
  const kiriNav = document.querySelector('aside nav button[data-view="usb"]')?.closest("nav");
  if (pinned.length && kiriNav) {
    const rows = pinned.map((p) => {
      const sec = p.places?.section;
      const pg = p.places?.page;
      const label = sec ? sec.name : pg.label;
      const target = sec && sec.pages?.length ? `${p.id}:${sec.pages[0].id}` : p.id;
      const count = sec
        ? sec.pages?.reduce((sum, g) => sum + (typeof g.count === "number" ? g.count : 0), 0) || ""
        : (pg?.count != null ? pg.count : "");
      return `<button class="plside" data-plview="${plEsc(target)}" data-plglobal="${plEsc(p.id)}">${plMark(p, 16)}<span class="lbl">${plEsc(label)}</span><span class="count">${plEsc(count)}</span></button>`;
    }).join("");
    kiriNav.insertAdjacentHTML("beforeend", rows);
  }

  document.querySelectorAll("[data-plview]").forEach((b) => {
    const pid = b.dataset.plglobal;
    const active = P.page && (b.dataset.plview === P.page || (pid && (P.page === pid || P.page.startsWith(pid + ":"))));
    if (active) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  });
  if (P.page) document.querySelectorAll("aside nav button[data-view]").forEach((b) => b.removeAttribute("aria-current"));
}

function openPluginsManager(subTab) {
  if (!pluginsOn()) return;
  if (subTab) P.mgrTab = subTab;
  P.page = null;
  P.set = "__manager__";
  if (P.mgrTab === "activity") { P.actf = "all"; P.actPage = 1; fetchActivityPage("", "all", 1); }
  if (!P.catalog.length) sendPlugin("catalog", "", {});
  show("settings");
  render();
}

function openPluginPage(key) {
  if (!pluginsOn()) return;
  dropSecretsExcept(""); // leaving a plugin's Settings for one of its pages
  if (key === "plugins" || key.startsWith("plugins:")) {
    return openPluginsManager(key.split(":")[1] || P.mgrTab || "installed");
  }
  if (typeof closeDetail === "function") closeDetail();
  closePanel();
  if (typeof closeMenu === "function") closeMenu();
  P.page = key;
  P.tab = null;
  ui.detail = null;
  ui.imgd = null;
  render();
  const c = $("content");
  if (c) c.scrollTop = 0;
}

function drawPluginPage() {
  const key = P.page;
  const [pid, rawGid] = key.split(":");
  $("ltabs").hidden = true;
  setHTML($("hright"), "");
  $("subtitle").textContent = "";
  if (pid === "plugins") return openPluginsManager(rawGid || P.mgrTab || "installed");

  const p = P.byId[pid];
  if (!p || !p.on) { P.page = null; return render(); }
  const sec = p.places?.section;
  const gid = sec ? (rawGid || sec.pages?.[0]?.id || "") : "";
  const pg = sec ? sec.pages.find((g) => g.id === gid) : p.places?.page;
  if (!pg) { P.page = null; return render(); }

  setHTML($("title"), sec ? plEsc(sec.name) : plEsc(pg.label));
  if (sec && sec.pages?.length > 1) {
    $("ltabs").hidden = false;
    setHTML($("ltabs"), sec.pages.map((g) =>
      `<button class="ltab ${g.id === gid ? "on" : ""}" aria-pressed="${g.id === gid}" data-plview="${plEsc(p.id)}:${plEsc(g.id)}">${plEsc(g.label)}${g.count != null ? ` <span class="n">${plEsc(g.count)}</span>` : ""}</button>`
    ).join(""));
  }

  const pageId = gid || "main";
  const cacheKey = `page:${p.id}:${pageId}`;
  const res = p.state === "static"
    ? { state: "ok", data: { blocks: [{ empty: { title: pg.label, text: p.description || "Static plugin." } }] } }
    : cachedJob(cacheKey, p.id, { kind: "page", page: pageId });

  setHTML($("hright"), `${(sec?.settings || p.settings?.length) ? `<button class="btn sm" data-plgo="settings" data-plowner="${plEsc(p.id)}">${ic("wrench")} Settings</button>` : ""}<button class="btn sm" data-plrefresh="${plEsc(cacheKey)}">Refresh</button>`);
  if (res.state === "loading") {
    setHTML($("content"), `<div class="plbody"><p class="pltext">Loading ${plEsc(pg.label)}…</p></div>`);
    return;
  }
  if (res.state === "err") {
    setHTML($("content"), `<div class="plbody"><div class="plnotice bad"><span>${plEsc(res.error)}</span><button class="btn sm" data-plrefresh="${plEsc(cacheKey)}">Try again</button></div></div>`);
    return;
  }
  const d = res.data || {};
  $("subtitle").textContent = d.subtitle || "";
  setHTML($("content"), `<div class="plbody">${renderBlocks(d.blocks, p)}<div class="plby">${plMark(p, 12)}<span>Drawn by Kiri from <b>${plEsc(p.name)}</b>${p.publisher ? `, by ${plEsc(p.publisher)}` : ""}.</span></div></div>`);
}

function pluginKindLabel(p) {
  const pl = p.places || {};
  if (pl.share?.length) return "Share provider";
  if (pl.deploy?.length) return "Deploy provider";
  if (pl.scan?.length) return "Security scanner";
  if (pl.checks?.length) return "Policy & checks";
  if (pl.status && !pl.page && !pl.section) return "Status monitor";
  return p.runs === "container" ? "Container plugin" : "WebAssembly plugin";
}

function matchesFilter(p, filter, q) {
  if (q) {
    const hay = `${p.name} ${p.id} ${p.publisher || ""} ${p.description || ""}`.toLowerCase();
    if (!hay.includes(q)) return false;
  }
  const pl = p.places || {};
  const isProvider = !!(pl.share?.length || pl.deploy?.length || pl.scan?.length);
  if (filter === "providers") return isProvider;
  if (filter === "tools") return !isProvider;
  return true;
}

/* ---------- Plugins page and plugin page (design: plugins-page-and-settings) ---------- */
const SEARCH_SVG = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="6.5"/><path d="m16 16 4.5 4.5"/></svg>`;
// A plugin's own signature only proves its files match the key they came with, which
// anyone can make. "Verified" needs the publisher and key Kiri's directory gives for that plugin.
const isVerified = (p) => !!(p.verified || (p.pubkey && P.catalog.some((c) => c.id === p.id && c.publisher === p.publisher && c.source === "directory" && c.verified && c.pubkey === p.pubkey)));
const VF_SEAL = `<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 1l2 1.2 2.3-.1.9 2.1 1.9 1.3-.5 2.3.5 2.3-1.9 1.3-.9 2.1-2.3-.1L8 15l-2-1.3-2.3.1-.9-2.1L.9 10.4l.5-2.3-.5-2.3 1.9-1.3.9-2.1 2.3.1L8 1zm-.9 9.6l4-4-1-1-3 3-1.3-1.3-1 1 2.3 2.3z"/></svg>`;
const vfTick = (p) => (isVerified(p) ? `<span class="plx-vf" title="From a publisher Kiri has verified">${VF_SEAL}Verified</span>`
  : p.signed ? `<span class="plx-vf own" title="Signed, but Kiri could not confirm the publisher">Signed</span>` : "");
const toneDot = (tone) => (tone && tone !== "plain" ? `<span class="plx-dot ${toneOf(tone)}"></span>` : "");
const labelOf = (x) => x?.label || x?.name || x?.id || "";
const toneOf = (t) => (Object.prototype.hasOwnProperty.call(TONE, t) ? TONE[t] : "");

// What the window hides of a plugin: one switch per place in its settings.
// Kiri hides it; the plugin isn't asked.
function saveHidden() { try { localStorage.setItem("kiri.pl.hidden", JSON.stringify([...P.hidden].filter((k) => !k.includes(":col:")))); } catch {} }
const placeOn = (p, key) => (key === "pin" ? P.pinned.has(p.id) : !P.hidden.has(`${p.id}:${key}`));
const shareProvs = () => enabled().filter((p) => p.places?.share?.length && (placeOn(p, "share") || Object.keys(p.shares || {}).length));
const offered = (w) => !w.p || placeOn(w.p, "share");
const actsOf = (p) => (placeOn(p, "menu") ? (p.places?.actions || []) : []);

const fieldOf = (p, k) => (k ? (p.settings || []).find((f) => f.key === k) : null);
const acctField = (p) => (p.account?.service ? fieldOf(p, p.account.secret) : null);
const needsSetup = (p) => { const f = acctField(p); return !!f && !f.set; };
function verNewer(a, b) {
  const n = (v) => String(v || "").split(/[.+-]/).map((x) => parseInt(x, 10) || 0);
  const x = n(a), y = n(b);
  for (let i = 0; i < 3; i++) if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) > (y[i] || 0);
  return false;
}
function updateFor(p) {
  const c = P.catalog.find((x) => x.id === p.id && x.source === "directory");
  return c && verNewer(c.version, p.version) ? c.version : "";
}
function rowBadge(p) {
  if (!p.on) return ["Off", ""];
  if (needsSetup(p)) return ["Needs setup", "warning"];
  const u = updateFor(p);
  if (u) return [`Update ${u}`, "info"];
  if (!p.signed) return ["From a folder", ""];
  return null;
}
function rowStatus(p) {
  if (!p.on) return null;
  if (p.state === "failed") return { text: p.error || "Couldn't start", tone: "bad" };
  if (needsSetup(p)) return { text: `Add your ${acctField(p).label || "key"}`, tone: "warning" };
  if (p.status?.text) return { text: String(p.status.text), tone: p.status.tone || "" };
  return null;
}
// Lines kept for a plugin: the engine's count, or counted here when the window holds every line.
const usedCount = (id) => (P.actLocal ? P.activity.reduce((n, l) => n + (l.id === id ? 1 : 0), 0) : P.actCounts[id] || 0);
const isSigned = (p) => !!(p.signed || p.verified);
const passesShow = (p) => (isSigned(p) ? P.only.verified : P.only.folders);
// A catalogue entry says which images it is for; Kiri matches that against
// the containers on this computer. Nothing is sent anywhere.
function whyFor(p) {
  if (!p.suggest) return "";
  const c = (ui.containers || []).find((x) => x.Image && globMatch(p.suggest, x.Image));
  return c ? `You run ${c.Image}` : "";
}
const catTitle = (c) => { const s = String(c || "").trim(); return s ? s.charAt(0).toUpperCase() + s.slice(1) : "More plugins"; };

const ACT_SIZES = [15, 30, 60];
// One page of activity, newest first: the engine sends just that page, the total and the
// count for each plugin. What is on screen stays until the reply for this request comes.
function fetchActivityPage(id, filter, page) {
  const pid = id || "", f = filter || "all", n = Math.max(1, page || 1);
  P.actSeq += 1;
  P.actWant = { pid, f, scope: `${pid}|${f}`, page: n, size: P.actSize };
  sendPlugin("activity", pid, { filter: f, offset: (n - 1) * P.actSize, limit: P.actSize, seq: P.actSeq });
}
function activityPid() { return P.set && P.set !== "__manager__" ? P.set : ""; }
// Turn to a page: cut the lines we hold when the window has them all, else ask the engine.
function turnActivityPage(page) {
  if (!P.actLocal) return fetchActivityPage(activityPid(), P.actf, page);
  P.actPage = Math.max(1, page || 1);
  render();
}

function fmtTook(ms) { return ms >= 1000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.round(ms || 0)} ms`; }
function actLines(id) {
  const all = id ? P.activity.filter((l) => l.id === id) : P.activity;
  if (P.actf === "http") return all.filter((l) => l.kind === "http.fetch");
  if (P.actf === "problems") return all.filter((l) => !l.ok);
  return all;
}
function activityPager(total, page, pages, size) {
  const nums = [...new Set([1, 2, page - 1, page, page + 1, pages - 1, pages])].filter((n) => n >= 1 && n <= pages).sort((a, b) => a - b);
  let h = "", last = 0;
  for (const n of nums) {
    if (n - last > 1) h += `<span class="gap" aria-hidden="true">…</span>`;
    h += `<button type="button" class="pg" data-plxpage="${n}" ${n === page ? 'aria-current="page"' : ""} aria-label="Page ${n}">${n}</button>`;
    last = n;
  }
  const from = (page - 1) * size + 1, to = Math.min(total, page * size);
  return `<div class="plx-actfoot"><span>${from}–${to} of ${total} lines</span><span class="sp"></span>
      <label class="size">Per page <select data-plxsize aria-label="Lines per page">${ACT_SIZES.map((n) => `<option value="${n}" ${n === P.actSize ? "selected" : ""}>${n}</option>`).join("")}</select></label>
      <div class="pager" role="navigation" aria-label="Pages"><button type="button" class="btn sm" data-plxpage="${page - 1}" ${page <= 1 ? "disabled" : ""}>‹ Newer</button>${h}<button type="button" class="btn sm" data-plxpage="${page + 1}" ${page >= pages ? "disabled" : ""}>Older ›</button></div></div>`;
}
function activityHTML(id) {
  const rows = actLines(id), scope = `${id || ""}|${P.actf}`, sh = P.actShown;
  // The engine's page for another plugin or filter is not this view's: wait for ours.
  const waiting = !P.actLocal && (!sh || sh.scope !== scope);
  const size = P.actLocal ? P.actSize : sh?.size || P.actSize;
  const total = waiting ? 0 : P.actLocal ? rows.length : Math.max(sh.total, sh.offset + rows.length);
  const pages = Math.max(1, Math.ceil(total / size));
  const page = Math.min(P.actLocal ? P.actPage : Math.floor((sh?.offset || 0) / size) + 1, pages);
  const visible = waiting ? [] : P.actLocal ? rows.slice((page - 1) * size, page * size) : rows.slice(0, size);
  const filters = [["all", "All"], ["http", "Internet"], ["problems", "Problems"]];
  const result = (l) => (l.ok ? `<span class="plbadge good">Allowed</span>` : `<span class="plbadge bad">${/^refused/i.test(l.text || "") ? "Refused" : "Failed"}</span>`);
  return `<div class="plx-atool"><div class="ltabs" role="group" aria-label="Filter activity">${filters.map(([k, l]) => `<button type="button" class="ltab" aria-pressed="${P.actf === k}" data-plxaf="${k}">${l}</button>`).join("")}</div>
      <span class="sp"></span><span class="hint">Every job and host call is kept, 500 at most</span>
      <button type="button" class="btn sm" data-plxcopy="${plEsc(id || "")}" ${visible.length ? "" : "disabled"}>${ic(P.actCopied ? "check" : "copy")}${plEsc(P.actCopied || "Copy")}</button></div>
    ${visible.length ? `<div class="plx-actwrap"><table class="plx-act"><thead><tr><th style="width:76px">Time</th>${id ? "" : `<th style="width:130px">Plugin</th>`}<th style="width:130px">Action</th><th>Details</th><th style="width:84px">Result</th><th class="r" style="width:84px">Duration</th></tr></thead>
      <tbody>${visible.map((l) => `<tr><td class="m">${plEsc(new Date(l.at).toTimeString().slice(0, 8))}</td>${id ? "" : `<td>${plEsc(P.byId[l.id]?.name || l.id)}</td>`}<td class="m k">${plEsc(l.kind)}</td><td class="w">${plEsc(l.text)}</td><td>${result(l)}</td><td class="r m">${plEsc(fmtTook(l.ms))}</td></tr>`).join("")}</tbody></table>
      </div>${total > ACT_SIZES[0] ? activityPager(total, page, pages, size) : ""}`
      : `<div class="plx-none">${waiting ? "Loading…" : P.actf === "all" ? "Nothing yet. Every job Kiri gives a plugin, and every call the plugin makes, shows here." : "Nothing matches this filter."}</div>`}`;
}

function managerHTML(tab) {
  P.mgrTab = tab === "activity" ? "activity" : "installed";
  if (P.mgrTab === "activity") {
    return `<div class="pane plbody plmgr plx wide"><button type="button" class="plback" data-plxact="page">${ic("caret", "i back")}Plugins</button>
      <div class="plx-ph"><h3>Activity of all plugins</h3></div>${activityHTML("")}</div>`;
  }
  const q = (P.search || "").trim().toLowerCase();
  const f = P.filter === "providers" || P.filter === "tools" ? P.filter : "all";
  const filters = [["all", "All"], ["providers", "Providers"], ["tools", "Tools"]];

  const yours = P.list.filter((p) => matchesFilter(p, f, q) && passesShow(p));
  if (P.sort === "used") yours.sort((a, b) => usedCount(b.id) - usedCount(a.id) || a.name.localeCompare(b.name));
  else yours.sort((a, b) => a.name.localeCompare(b.name));
  const shown = P.mgrAll ? yours : yours.slice(0, 4), rest = yours.slice(shown.length);

  const row = (p) => {
    const b = rowBadge(p), st = rowStatus(p);
    return `<div class="plx-row" data-plopen="${plEsc(p.id)}">
      ${plMark(p, 30)}
      <div class="meta"><div class="nm"><button type="button" class="plx-name" data-plxopen="${plEsc(p.id)}">${plEsc(p.name)}</button>${vfTick(p)}</div>
        <div class="sub">${b ? `<span class="plbadge ${b[1]}">${plEsc(b[0])}</span><i>·</i>` : ""}<span>${plEsc(pluginKindLabel(p))}</span><i>·</i><span>By ${plEsc(p.publisher || "you")}</span></div></div>
      ${st ? `<span class="st ${toneOf(st.tone)}" title="${plEsc(st.text)}">${toneDot(st.tone)}<span>${plEsc(st.text)}</span></span>` : ""}
      <button type="button" class="plx-more" data-plmgrmenu="${plEsc(p.id)}" aria-label="More">⋯</button>
    </div>`;
  };
  const cat = (p, why) => `<div class="plx-cat" data-plopen="${plEsc(p.id)}">
      ${plMark(p, 30)}
      <div class="meta"><div class="nm"><button type="button" class="plx-name" data-plxopen="${plEsc(p.id)}">${plEsc(p.name)}</button>${vfTick(p)}</div>
        ${p.description ? `<div class="ds">${plEsc(p.description)}</div>` : ""}
        <div class="sub">${why ? `<span class="why">${ic("cube")}${plEsc(why)}</span>` : `<span>${plEsc(p.category ? catTitle(p.category) : pluginKindLabel(p))}</span><i>·</i><span>By ${plEsc(p.publisher || "local")}</span>`}</div></div>
    </div>`;

  const discover = P.catalog.filter((p) => !P.byId[p.id] && matchesFilter(p, f, q) && passesShow(p));
  const suggested = discover.map((p) => [p, whyFor(p)]).filter(([, w]) => w);
  const secs = [];
  if (suggested.length) secs.push(["Suggested for what you run", "__suggested__", suggested]);
  for (const p of discover) {
    if (suggested.some(([s]) => s === p)) continue;
    const title = catTitle(p.category);
    let s = secs.find((x) => x[1] === title);
    if (!s) secs.push((s = [title, title, []]));
    s[2].push([p, ""]);
  }
  const secHTML = ([title, key, items]) => {
    const open = P.catOpen.has(key), list = open ? items : items.slice(0, 4);
    return `<div class="plx-sec"><div class="plx-sech"><h4>${plEsc(title)}</h4>${items.length > 4 ? `<button type="button" class="all" data-plxsec="${plEsc(key)}">${open ? "Show fewer" : "Show all"} ${ic("caret", "i fwd")}</button>` : ""}</div>
      <div class="plx-grid">${list.map(([p, why]) => cat(p, why)).join("")}</div></div>`;
  };

  const nothing = !yours.length && !secs.length;
  return `<div class="pane plbody plmgr plx">
    <div class="plx-ph"><div class="plx-ttl"><h3>Plugins</h3><span class="tag beta">Closed beta</span></div><button type="button" class="plx-more" data-plxmenu="page" aria-label="More">⋯</button></div>
    <div class="plx-beta" role="note"><span><b>Closed beta testing:</b> Plugins are still in testing and may change or break. If you hit an issue, please <button type="button" class="link" data-open-site="${FEEDBACK_URL}?title=${encodeURIComponent("Plugins: ")}">report a problem</button>.</span></div>
    <div class="pltop">
      <div class="plsearch">${SEARCH_SVG}<input type="search" data-plsearch value="${plEsc(P.search || "")}" placeholder="Search plugins"></div>
      <div class="plx-seg" role="group" aria-label="Filter plugins">${filters.map(([k, l]) => `<button type="button" aria-pressed="${f === k}" data-plfilter="${k}">${l}</button>`).join("")}</div>
      <button type="button" class="btn sm plx-icon" data-plxmenu="sort" title="Sort and show" aria-label="Sort and show">${ic("sliders")}</button>
      <button type="button" class="btn sm primary" data-pladdmenu>Add ${ic("caret", "i dd")}</button>
    </div>
    ${yours.length ? `<div class="plx-sec">
      <div class="plx-sech"><h4>Your plugins<span>${yours.length}</span></h4>${yours.length > 4 ? `<button type="button" class="all" data-plxall>${P.mgrAll ? "Show fewer" : "Show all"} ${ic("caret", "i fwd")}</button>` : ""}</div>
      <div class="plx-yours">${shown.map(row).join("")}</div>
      ${rest.length ? `<div class="plx-yfoot"><button type="button" data-plxall>${plEsc(rest.map((p) => p.name).join(rest.length === 2 ? " and " : ", "))}</button></div>` : ""}
    </div>` : ""}
    ${secs.map(secHTML).join("")}
    ${nothing ? `<div class="plx-none">${q ? `No plugins match “${plEsc(P.search.trim())}”.` : P.list.length || P.catalog.length ? "No plugins match what's shown. Change the filter to see more." : "No plugins yet. Add one from a folder with Add."}</div>` : ""}
  </div>`;
}

/* ----- the plugin page ----- */
function draftOf(id) { return (P.draft[id] ||= {}); }
function valsOf(p) {
  const d = P.draft[p.id] || {};
  return Object.fromEntries((p.settings || []).filter((f) => f.type !== "secret").map((f) => [f.key, f.key in d ? d[f.key] : f.value]));
}
// What Save would send: changed values of the settings that show, and any
// secret that was typed.
// A number setting is typed as text and kept as typed; this is the number it stands for, or NaN.
function numOf(v) { return typeof v === "number" ? v : /^-?\d+(\.\d+)?$/.test(String(v).trim()) ? Number(String(v).trim()) : NaN; }
function changedVals(p) {
  const d = P.draft[p.id] || {}, vals = valsOf(p), out = {};
  for (const f of p.settings || []) {
    if (!(f.key in d)) continue;
    if (!settingVisible(f, vals)) continue;
    // A typed secret counts only while its field is on screen: no key yet, or Replace was clicked.
    if (f.type === "secret") { if (d[f.key] && (!f.set || P.replacing === `${p.id}|${f.key}`)) out[f.key] = d[f.key]; continue; }
    const v = f.type === "number" ? numOf(d[f.key]) : d[f.key];
    if (JSON.stringify(v) !== JSON.stringify(f.value)) out[f.key] = v;
  }
  return out;
}
// A typed secret doesn't outlive the screen it was typed on.
function dropSecrets(id) {
  const d = P.draft[id], p = P.byId[id];
  if (d) for (const k of Object.keys(d)) if (!p || fieldOf(p, k)?.type === "secret") delete d[k];
  if (P.replacing.startsWith(`${id}|`)) P.replacing = "";
}
function dropEditing(id) { for (const k of [...P.editing]) if (!id || k.startsWith(`${id}|`)) P.editing.delete(k); }
function dropSecretsExcept(keep) { for (const id of Object.keys(P.draft)) if (id !== keep) dropSecrets(id); }

function placeRows(p) {
  const pl = p.places || {}, rows = [];
  if (pl.share?.length) rows.push({ key: "share", icon: "globe", t: `Share › ${labelOf(pl.share[0]) || p.name}`, d: "A choice in Share and in the share picker" });
  if (pl.actions?.length) rows.push({ key: "menu", icon: "cube", t: pl.actions.length === 1 ? "Menu item" : "Menu items", d: pl.actions.map((a) => `“${labelOf(a)}”`).join(", ") });
  if (pl.status) rows.push({ key: "note", icon: "info", t: "Status bar note", d: p.status?.text ? `“${String(p.status.text).slice(0, 40)}” at the bottom of the window` : "A short note at the bottom of the window" });
  if (pl.notices) rows.push({ key: "notices", icon: "chatdots", t: "Notices", d: "Short messages from the plugin in the window" });
  if (pl.page || pl.section) rows.push({ key: "pin", icon: "sidebar", t: "Show in sidebar", d: `A shortcut to ${p.name} in Kiri's sidebar` });
  return rows;
}
function addsOf(p) {
  const pl = p.places || {}, out = [], names = (l) => (l || []).map(labelOf).filter(Boolean).join(", ");
  for (const s of pl.share || []) out.push(["globe", "A way to share", `Share › ${labelOf(s) || p.name}`]);
  for (const s of pl.deploy || []) out.push(["send", "A way to deploy", labelOf(s) || p.name]);
  for (const s of pl.scan || []) out.push(["shieldcheck", "A scanner", labelOf(s) || p.name]);
  if (pl.actions?.length) out.push(["cube", pl.actions.length === 1 ? "A menu item" : `${pl.actions.length} menu items`, names(pl.actions)]);
  if (pl.status) out.push(["info", "A status bar note", "At the bottom of the window"]);
  if (pl.section) out.push(["sidebar", "Its own pages", names(pl.section.pages)]);
  else if (pl.page) out.push(["sidebar", "Its own page", labelOf(pl.page)]);
  if (pl.tabs?.length) out.push(["steps", "Tabs on detail pages", names(pl.tabs)]);
  if (pl.columns?.length) out.push(["stack", "Columns in lists", names(pl.columns)]);
  if (pl.checks?.length) out.push(["shieldcheck", "Checks", "Before a pull, a build or a run"]);
  if (pl.notices) out.push(["chatdots", "Notices", "Short messages in the window"]);
  return out;
}
const runsIn = (p) => (p.runs === "container" ? "a container" : p.runs === "wasm" ? "WebAssembly" : "");

// Text is saved with the Save beside its field (or Enter); switches and choices save as they change.
function saveBtn(p, changed) {
  return `<button type="submit" class="btn sm primary" ${changed && !P.saving[p.id] ? "" : "disabled"}>Save</button>`;
}
function secretCtl(p, f, d) {
  const k = plEsc(f.key);
  if (!f.set || P.replacing === `${p.id}|${f.key}`) {
    return `<input class="field mono" type="password" data-plfield="${k}" data-plsecret="1" autocomplete="off" spellcheck="false" placeholder="${f.set ? `Paste the new ${plEsc((f.label || "secret").toLowerCase())}` : `Paste your ${plEsc((f.label || "secret").toLowerCase())}`}" style="width:210px">${f.set ? `<button type="button" class="btn sm" data-plxreplace="">Cancel</button>` : ""}${saveBtn(p, f.key in d && !!d[f.key])}`;
  }
  return `<span class="plx-secret"><span aria-hidden="true">••••••••••</span><span class="kc">${ic("lock")}Saved</span></span><button type="button" class="btn sm" data-plxreplace="${k}">Replace</button>`;
}
function fieldCtl(p, f, vals, d) {
  const k = plEsc(f.key), v = vals[f.key];
  if (f.type === "secret") return secretCtl(p, f, d);
  if (f.type === "switch") return `<button type="button" class="plswitch" role="switch" aria-checked="${v ? "true" : "false"}" aria-label="${plEsc(f.label)}" data-plxsw="${k}"></button>`;
  if (f.type === "choice" && f.style === "segmented") return `<div class="plx-seg" role="radiogroup" aria-label="${plEsc(f.label)}">${(f.choices || []).map((c) => `<button type="button" role="radio" aria-checked="${c === v}" aria-pressed="${c === v}" data-plxset="${k}" data-v="${plEsc(c)}">${plEsc(choiceLabel(c))}</button>`).join("")}</div>`;
  if (f.type === "choice") return `<select class="field" data-plfield="${k}">${(f.choices || []).map((c) => `<option value="${plEsc(c)}" ${c === v ? "selected" : ""}>${plEsc(choiceLabel(c))}</option>`).join("")}</select>`;
  // A saved value is shown, not left open: changing it starts with Edit.
  const saved = f.value != null && String(f.value) !== "";
  const open = !saved || P.editing.has(`${p.id}|${f.key}`) || f.key in d || !!(P.setErrors[p.id] || {})[f.key];
  if (!open) return `<span class="plx-val ${f.type === "number" ? "" : "m"}" title="${plEsc(f.value)}">${plEsc(f.value)}</span><button type="button" class="btn sm" data-plxedit="${k}" aria-label="Edit ${plEsc(f.label)}">Edit</button>`;
  const cancel = saved ? `<button type="button" class="btn sm" data-plxeditx="${k}">Cancel</button>` : "";
  const save = saveBtn(p, f.key in d);
  if (f.type === "number") return `<input class="field" type="text" inputmode="decimal" data-plnum="1" data-plfield="${k}" value="${plEsc(v ?? "")}" style="width:84px;text-align:end">${cancel}${save}`;
  return `<input class="field" type="${f.type === "url" ? "url" : "text"}" data-plfield="${k}" value="${plEsc(v ?? "")}" spellcheck="false" style="width:210px">${cancel}${save}`;
}
function fieldRow(p, f, vals, d, errs) {
  const changed = f.type !== "secret" && f.key in d && JSON.stringify(d[f.key]) !== JSON.stringify(f.value);
  const link = f.link ? ` <button type="button" class="lnk" data-plgo="url:${plEsc(f.link)}" data-plowner="${plEsc(p.id)}">Make one ${ic("arrowupright")}</button>` : "";
  return `<div class="plx-frow ${Object.keys(f.when || {}).length ? "sub" : ""}">
    <div class="lab"><div class="t">${plEsc(f.label)}${f.key in (P.saving[p.id]?.vals || {}) ? `<span class="plx-saving">Saving…</span>` : changed ? `<span class="plx-dot info" title="Changed"></span>` : ""}</div>${f.help || link ? `<div class="d">${plEsc(f.help || "")}${link}</div>` : ""}
      ${errs[f.key] ? `<div class="plerr">${plEsc(errs[f.key])}</div>` : ""}</div>
    <div class="ctl">${fieldCtl(p, f, vals, d)}</div></div>`;
}

function accountHTML(p, d, errs) {
  const a = p.account, f = acctField(p);
  if (!a?.service || !f) return "";
  const sites = (p.sites || []).map((s) => `<span class="mono">${plEsc(s)}</span>`).join(" and ");
  const label = (f.label || "key").toLowerCase();
  const link = f.link ? `<button type="button" class="lnk" data-plgo="url:${plEsc(f.link)}" data-plowner="${plEsc(p.id)}">Get one from ${plEsc(a.service)} ${ic("arrowupright")}</button>` : "";
  const saving = !!P.saving[p.id];
  if (!f.set) {
    return `<div class="plx-gt"><h5>${plEsc(a.service)} account</h5><span>Needed before anything else works</span></div>
    <div class="plx-box"><div class="plx-connect">
      ${plMark(p, 40)}
      <div><h6>Connect your ${plEsc(a.service)} account</h6>
      <p>Paste your ${plEsc(label)}. Kiri keeps it on this computer and gives it to this plugin only${sites ? `, which can reach ${sites}` : ""}.</p>
      <div class="form"><input class="field mono" type="password" data-plfield="${plEsc(f.key)}" data-plsecret="1" autocomplete="off" spellcheck="false" placeholder="Paste your ${plEsc(label)}" ${saving ? "disabled" : ""}>
        <button type="button" class="btn sm primary" data-plxsave="${plEsc(p.id)}" ${saving ? "disabled" : ""}>${saving ? `Checking with ${plEsc(a.service)}…` : "Connect"}</button></div>
      ${errs[f.key] ? `<div class="plerr">${plEsc(errs[f.key])}</div>` : ""}
      ${link ? `<div class="foot">${link}</div>` : ""}</div>
    </div></div>`;
  }
  const c = P.acct[p.id];
  const when = c?.at ? `checked at ${new Date(c.at).toTimeString().slice(0, 5)}` : "";
  const line = c?.state === "checking" ? "Checking…"
    : c?.state === "ok" ? [c.detail, when].filter(Boolean).join(" · ")
    : c?.state === "bad" ? c.error || `${a.service} turned the ${label} down`
    : `The ${label} is saved`;
  const title = c?.state === "ok" && c.who ? `Connected as ${c.who}` : c?.state === "bad" ? "Not connected" : "Connected";
  return `<div class="plx-gt"><h5>${plEsc(a.service)} account</h5></div>
  <div class="plx-box">
    <div class="plx-acct">${plMark(p, 32)}
      <div class="who"><div class="t">${plEsc(title)}</div><div class="d">${toneDot(c?.state === "bad" ? "bad" : c?.state === "checking" ? "" : "good")}<span>${plEsc(line)}</span></div></div>
      ${a.check && p.on ? `<button type="button" class="btn sm" data-placctcheck="${plEsc(p.id)}" ${c?.state === "checking" ? "disabled" : ""}>${ic("regen")}Check again</button>` : ""}
    </div>
    ${fieldRow(p, f, {}, d, errs)}
  </div>`;
}

function settingsTabHTML(p) {
  const d = P.draft[p.id] || {}, errs = P.setErrors[p.id] || {}, vals = valsOf(p);
  const af = acctField(p);
  const fields = (p.settings || []).filter((f) => f !== af);
  const groups = [{ id: "", title: "Settings", help: "" }, ...(p.groups || [])];
  const known = new Set((p.groups || []).map((g) => g.id));
  const boxes = groups.map((g) => {
    const gf = fields.filter((f) => (g.id ? f.group === g.id : !f.group || !known.has(f.group)) && settingVisible(f, vals));
    if (!gf.length) return "";
    return `<div class="plx-gt"><h5>${plEsc(g.title)}</h5>${g.help ? `<span>${plEsc(g.help)}</span>` : ""}</div>
      <div class="plx-box">${gf.map((f) => fieldRow(p, f, vals, d, errs)).join("")}</div>`;
  }).join("");
  const places = placeRows(p);
  const live = Object.keys(p.shares || {}).length;
  const secrets = (p.settings || []).filter((f) => f.type === "secret" && f.set).length;
  return `<div class="plx-set">
    ${accountHTML(p, d, errs)}
    ${boxes}
    ${!af && !boxes ? `<div class="plx-box"><div class="plx-frow"><div class="lab"><div class="t">No settings</div><div class="d">${plEsc(p.name)} works as it is. What it can do is on Permissions.</div></div></div></div>` : ""}
    ${places.length ? `<div class="plx-gt"><h5>In Kiri</h5><span>Where ${plEsc(p.name)} shows up. Turning one off hides it; the plugin isn't asked.</span></div>
    <div class="plx-box">${places.map((x) => {
      const on = placeOn(p, x.key);
      return `<div class="plx-frow"><span class="plx-pico">${ic(x.icon)}</span>
        <div class="lab"><div class="t">${plEsc(x.t)}</div><div class="d">${plEsc(x.d)}</div></div>
        <div class="ctl"><button type="button" class="plswitch" role="switch" aria-checked="${on ? "true" : "false"}" aria-label="${plEsc(x.t)}" data-plxplace="${x.key}"></button></div></div>`;
    }).join("")}</div>` : ""}
    <div class="plx-gt"><h5>Remove</h5></div>
    <div class="plx-box plx-danger"><div class="plx-frow"><div class="lab"><div class="t">Remove ${plEsc(p.name)}</div><div class="d">${live ? `Stops ${live} share${live === 1 ? "" : "s"}. ` : ""}Its settings${secrets ? " and saved secrets" : ""} are deleted.</div></div>
      <div class="ctl"><button type="button" class="btn sm danger" data-plrm="${plEsc(p.id)}">${ic("trash")}Remove</button></div></div></div>
  </div>`;
}

function permsTabHTML(p, installed) {
  return `<div class="plx-set">
    <div class="plx-gt"><h5>What ${plEsc(p.name)} can do</h5><span>${installed ? `You agreed to these when you added version ${plEsc(p.version || "0.1.0")}` : "You'll be asked to agree when you add it"}</span></div>
    <div class="plx-box">${(p.perms || []).length ? (p.perms || []).map((t) => `<div class="plx-perm"><span class="plx-pico">${ic("plug")}</span><div class="t">${plEsc(t)}</div></div>`).join("") : `<div class="plx-perm"><span class="plx-pico">${ic("plug")}</span><div class="t">Nothing beyond drawing in Kiri's window</div></div>`}</div>
    <div class="plx-gt"><h5>What it can't do</h5></div>
    <div class="plx-box"><div class="plx-perm"><span class="plx-pico">${ic("shieldcheck")}</span><div><div class="t">Everything else</div>
      <div class="d">No other sites, no Docker socket, no other plugin's secrets. A call it has no line for above is refused and shows in Activity. An update that asks for more asks you again.</div></div></div></div>
  </div>`;
}

function overviewTabHTML(p, installed) {
  const adds = addsOf(p);
  const shots = Array.isArray(p.screenshots) ? p.screenshots.filter((s) => typeof s === "string" && s.startsWith("data:image/")) : [];
  const moreUrl = `https://runkiri.com/plugins/${encodeURIComponent(p.id)}`;
  const ctrs = (Array.isArray(p.containers) ? p.containers : []).map((n) => {
    const c = (ui.pluginContainers || []).find((x) => (x.Names?.[0] || "").replace(/^\//, "") === n);
    return `<small class="mono" data-plctr="${plEsc(n)}">${plEsc(n)}${c?.Status ? ` · ${plEsc(c.Status)}` : ""}</small>`;
  }).join("");
  return `<div class="plx-ov"><div>
    ${p.description ? `<p class="lead">${plEsc(p.description)}</p>` : ""}
    ${shots.length ? `<div class="plshots">${shots.map((src, i) => `<button type="button" class="plshot" data-plzoom="${plEsc(src)}" title="Click to enlarge"><img src="${plEsc(src)}" alt="${plEsc(p.name)} preview ${i + 1}"></button>`).join("")}</div>` : ""}
    ${adds.length ? `<div class="plx-gt"><h5>What it adds to Kiri</h5></div>
    <div class="plx-adds">${adds.map(([i, t, dd]) => `<div class="addc"><span class="plx-pico">${ic(i)}</span><div><div class="t">${plEsc(t)}</div>${dd ? `<div class="d">${plEsc(dd)}</div>` : ""}</div></div>`).join("")}</div>` : ""}
  </div>
  <div class="plx-facts">
    <div><div class="k">Publisher</div><div class="v">${plEsc(p.publisher || "You")}<small>${isVerified(p) ? "Signed and verified" : p.signed ? "Signed, publisher not confirmed" : installed ? "Not signed: added from a folder" : "Not verified"}</small></div></div>
    ${runsIn(p) ? `<div><div class="k">Runs in</div><div class="v">${p.runs === "container" ? "A container sandbox" : "A WebAssembly sandbox"}${ctrs}</div></div>` : ""}
    <div><div class="k">Internet</div><div class="v">${(p.sites || []).length ? p.sites.map((s) => `<span class="mono">${plEsc(s)}</span>`).join("<br>") : "None"}</div></div>
    <div><div class="k">Version</div><div class="v num">${plEsc(p.version || "0.1.0")}</div></div>
    <div>${p.homepage ? `<button type="button" class="lnk" data-plgo="url:${plEsc(p.homepage)}" data-plowner="${plEsc(p.id)}">${plEsc((() => { try { return new URL(p.homepage).hostname; } catch { return "Homepage"; } })())} ${ic("arrowupright")}</button>` : `<button type="button" class="lnk" data-plmore="${plEsc(moreUrl)}">Plugin page on runkiri.com ${ic("arrowupright")}</button>`}</div>
  </div></div>`;
}

function pluginPageHTML(p, installed) {
  const tabs = installed ? [["overview", "Overview"], ["settings", "Settings"], ["permissions", "Permissions"], ["activity", "Activity"]] : [["overview", "Overview"], ["permissions", "Permissions"]];
  if (!tabs.some(([k]) => k === P.ptab)) P.ptab = "overview";
  const needs = installed && needsSetup(p);
  const pill = !installed ? "" : !p.on ? ["", "Off"] : p.state === "failed" ? ["bad", "Couldn't start"] : needs ? ["warning", "Waiting for setup"] : p.state === "starting" ? ["", "Starting"] : ["good", p.runs === "static" ? "On" : "Running"];
  const hasPage = !!(p.places?.page || p.places?.section);
  const openTarget = hasPage ? (p.places.section?.pages?.[0]?.id ? `${p.id}:${p.places.section.pages[0].id}` : p.id) : "";
  const kind = installed ? pluginKindLabel(p) : p.category ? catTitle(p.category) : pluginKindLabel(p);
  const nAct = installed ? usedCount(p.id) : 0;
  const body = P.ptab === "settings" ? settingsTabHTML(p) : P.ptab === "permissions" ? permsTabHTML(p, installed) : P.ptab === "activity" ? activityHTML(p.id) : overviewTabHTML(p, installed);
  return `<form class="pane plbody plx ${P.ptab === "activity" ? "wide" : ""}" data-plsettings="${plEsc(p.id)}" novalidate>
    <div><button type="button" class="plback" data-plset="__manager__">${ic("caret", "i back")}Plugins</button>
    <div class="plx-dhead">
      ${plMark(p, 42)}
      <div class="hd"><h3><span>${plEsc(p.name)}</span>${vfTick(p)}</h3>
        <div class="sub"><span>${plEsc(kind)}</span><i>·</i><span>By ${plEsc(p.publisher || "you")}</span><i>·</i><span>v${plEsc(p.version || "0.1.0")}</span>${runsIn(p) ? `<i>·</i><span>Runs in ${runsIn(p)}</span>` : ""}</div></div>
      <div class="r">${installed
        ? `${hasPage && p.on ? `<button type="button" class="btn sm" data-plview="${plEsc(openTarget)}">Open</button>` : ""}
           <span class="plx-pill">${toneDot(pill[0]) || `<span class="plx-dot"></span>`}${pill[1]}</span>
           <button type="button" class="plswitch" role="switch" aria-checked="${p.on ? "true" : "false"}" data-pltoggle="${plEsc(p.id)}" title="${p.on ? "Switch off" : "Switch on"}" aria-label="${p.on ? "Switch off" : "Switch on"}"></button>
           <button type="button" class="plx-more" data-plmgrmenu="${plEsc(p.id)}" aria-label="More">⋯</button>`
        : `<button type="button" class="btn sm primary" data-plcatprompt="${plEsc(p.id)}">Add to Kiri</button>`}</div>
    </div></div>
    ${p.state === "failed" && p.error ? `<div class="plx-banner bad">${ic("warncircle")}<span>${plEsc(p.error)}</span></div>` : ""}
    ${needs && P.ptab !== "settings" ? `<div class="plx-banner">${ic("warncircle")}<span>${plEsc(p.name)} needs your ${plEsc((acctField(p).label || "key"))} before it can do anything.</span><button type="button" class="btn sm" data-plxtab="settings">Set up</button></div>` : ""}
    <div class="plx-tabs" role="tablist">${tabs.map(([k, l]) => `<button type="button" role="tab" aria-selected="${P.ptab === k}" class="${P.ptab === k ? "on" : ""}" data-plxtab="${k}">${l}${k === "settings" && needs ? `<span class="wd" title="Needs setup"></span>` : ""}${k === "activity" && nAct ? `<span class="n">${nAct}</span>` : ""}</button>`).join("")}</div>
    ${body}
  </form>`;
}

// Open a plugin's page on a tab. A plugin that needs setting up opens on Settings.
function openPlugin(id, tab) {
  const p = P.byId[id];
  P.page = null;
  P.set = id;
  P.replacing = "";
  dropEditing("");
  P.actf = "all";
  P.actPage = 1;
  P.ptab = tab || (p && needsSetup(p) ? "settings" : "overview");
  if (p) { fetchActivityPage(p.id, "all", 1); if (P.ptab === "settings") checkAccount(p, true); }
  if (ui.view !== "settings") show("settings");
  render();
}
// Ask the plugin who the saved key belongs to. `quiet` asks once per window.
function checkAccount(p, quiet) {
  if (!p?.account?.check || !p.on || needsSetup(p) || !acctField(p)) return;
  if (quiet && P.acct[p.id]) return;
  if (P.acct[p.id]?.state === "checking") return;
  P.acct[p.id] = { state: "checking" };
  const done = (c) => { P.acct[p.id] = { ...c, at: Date.now() }; if (P.set === p.id) render(); };
  callJob(p.id, { kind: "settings.check" }).then((res) => {
    if (res?.ok) return done({ state: "ok", who: String(res.who || ""), detail: String(res.detail || "") });
    const errs = res?.errors && typeof res.errors === "object" ? Object.values(res.errors).filter((x) => typeof x === "string") : [];
    done({ state: "bad", error: String(res?.error || errs[0] || "") });
  }).catch((e) => done({ state: "bad", error: String(e?.message || e) }));
}
function plToast(kind, text) { if (typeof toast === "function") toast(kind, text); }
// Where a plugin shows up is Kiri's own setting: a switch takes effect at once.
function setPlace(id, k, on) {
  if (k === "pin") { if (on) P.pinned.add(id); else P.pinned.delete(id); } else if (on) P.hidden.delete(`${id}:${k}`); else P.hidden.add(`${id}:${k}`);
  savePinned(); saveHidden(); renderSidebar(); renderStatusNotes();
  plToast("ok", "Saved");
  render();
}
// Send what changed to the plugin. `only` names the settings to send (a switch
// or a choice saves itself and leaves half-typed text alone).
function saveSettings(id, only) {
  const p = P.byId[id];
  if (!p) return;
  if (P.saving[id]) { P.resave[id] = true; return render(); }
  let vals = changedVals(p);
  if (only) {
    // A choice that brings up a setting still to be filled in (Named needs a Domain)
    // waits for it: the two are saved together with that setting's Save.
    const now = valsOf(p);
    const waits = (p.settings || []).some((f) => f.when && only.some((k) => k in f.when) && settingVisible(f, now)
      && (f.type === "secret" ? !f.set : f.value == null || String(f.value) === ""));
    if (waits) return render();
    vals = Object.fromEntries(Object.entries(vals).filter(([k]) => only.includes(k)));
  }
  // A number field that doesn't hold a number is turned down here; nothing is sent.
  const notNum = Object.keys(vals).filter((k) => fieldOf(p, k)?.type === "number" && Number.isNaN(vals[k]));
  if (notNum.length) {
    P.setErrors[id] = Object.fromEntries(notNum.map((k) => [k, "Enter a number"]));
    return render();
  }
  if (!Object.keys(vals).length) { if (!only) dropEditing(id); return render(); }
  P.setErrors[id] = {};
  const mine = (P.saving[id] = { at: Date.now(), vals });
  sendPlugin("set", id, vals);
  // The app answers every save; this is for an answer that never comes.
  setTimeout(() => { if (P.saving[id] === mine) { delete P.saving[id]; delete P.resave[id]; render(); } }, 90000);
  render();
}
// A switch or a choice that changed while a save was out is sent once that save is answered.
function saveQueued(id) {
  if (!P.resave[id]) return;
  delete P.resave[id];
  const p = P.byId[id], d = P.draft[id] || {};
  if (!p) return;
  const keys = Object.keys(d).filter((k) => { const f = fieldOf(p, k); return f && (f.type === "switch" || f.type === "choice"); });
  if (keys.length) saveSettings(id, keys);
}
// After a save the account is checked again, once the plugin list shows the saved key.
function recheckSaved() {
  for (const id of Object.keys(P.recheck)) {
    const p = P.byId[id];
    if (p && needsSetup(p)) continue;
    delete P.recheck[id];
    if (p && P.set === id && P.ptab === "settings") checkAccount(p, false);
  }
}
// The settings page is redrawn with the rest of the window: keep the field
// being typed in, its caret and the scroll position across a redraw.
function keepSettingsFocus() {
  const body = document.querySelector(".settings-body");
  if (!body || !P.set) return null;
  const a = document.activeElement, top = body.scrollTop;
  const sel = a && body.contains(a) ? (a.dataset.plfield != null ? `[data-plfield="${CSS.escape(a.dataset.plfield)}"]` : a.hasAttribute("data-plsearch") ? "[data-plsearch]" : "") : "";
  let range = null;
  if (sel) { try { range = [a.selectionStart, a.selectionEnd]; } catch {} }
  return () => {
    const b = document.querySelector(".settings-body");
    if (!b) return;
    b.scrollTop = top;
    const n = sel ? b.querySelector(sel) : null;
    if (n && document.activeElement !== n) {
      n.focus({ preventScroll: true });
      if (range && range[0] != null) { try { n.setSelectionRange(range[0], range[1]); } catch {} }
    }
  };
}

/* ---------- B / F: Context menus ---------- */
function decorateMenu(menu, kind, target) {
  if (!menu || !enabled().length) return;
  const danger = menu.querySelector("button.danger");
  const add = (html) => { const t = document.createElement("template"); t.innerHTML = html; menu.insertBefore(t.content, danger || null); };

  const choices = [];
  if (kind === "compose-project") choices.push(["deploy", "Deploy to", "send"]);
  if (kind === "image") choices.push(["scan", "Scan with", "shieldcheck"]);
  const chosen = choices.filter(([k]) => enabled().some((p) => p.places?.[k]?.length));
  if (chosen.length) {
    add(`<div class="plsep"></div>` + chosen.map(([k, l, i]) => `<button class="plsub" role="menuitem" data-plchoice="${k}">${ic(i, "kiriown")}${l}</button>`).join(""));
  }

  if (kind === "container" && target?.State === "running" && pubPorts(target).length && shareProvs().length) {
    const name = (target.Names?.[0] || "").replace(/^\//, "");
    const live = liveShares(name).map((x) => x.way);
    const items = [];
    for (const w of shareWays()) {
      if (live.includes(w.id) || !offered(w)) continue;
      items.push(`<button class="pl-shitem" role="menuitem" data-plmenushare="${plEsc(w.id)}|${plEsc(name)}">${tileMark(w.id, 14)}Share on ${plEsc(w.short)}</button>`);
    }
    if (items.length) add(`<div class="plsep"></div><div class="pl-shlbl">Share</div>` + items.join(""));
  }
  const mine = enabled()
    .map((p) => [p, actsOf(p).filter((a) => a.on === kind && matchesWhen(a.when, kind, target))])
    .filter(([, a]) => a.length);
  if (mine.length) {
    add(`<div class="plsep"></div>` + mine.map(([p, acts]) => acts.length > 2
      ? `<button class="plsub plitem" role="menuitem" data-plsubof="${plEsc(p.id)}">${plMark(p, 14)}${plEsc(p.name)}</button>`
      : acts.map((a) => `<button class="plitem" role="menuitem" data-plact="${plEsc(p.id)}|${plEsc(a.id)}">${plMark(p, 14)}${plEsc(a.label)}</button>`).join("")
    ).join(""));
  }
  if (danger && (chosen.length || mine.length)) add(`<div class="plsep"></div>`);
  menu._pl = { kind, target };

  const r = menu.getBoundingClientRect();
  if (r.bottom > innerHeight - 8) menu.style.top = `${Math.max(8, innerHeight - r.height - 8)}px`;
}

function openSubMenu(from, html) {
  document.querySelector(".plsubmenu")?.remove();
  const m = document.createElement("div");
  m.className = "menu plsubmenu";
  m.setAttribute("role", "menu");
  m.innerHTML = html;
  document.body.append(m);
  const r = from.getBoundingClientRect();
  const left = r.right + 4 + m.offsetWidth > innerWidth ? r.left - m.offsetWidth - 4 : r.right + 4;
  m.style.left = `${left}px`;
  m.style.top = `${Math.min(r.top - 4, innerHeight - m.offsetHeight - 8)}px`;
}

/* ---------- C / H: Detail tabs, facts, and list columns ---------- */
function decorateView() {
  renderSidebar();
  if (P.page || !enabled().length) return;
  const c = $("content");
  if (!c) return;

  if (ui.detail && c.querySelector("#dbody")) {
    const ctr = ctrOf(ui.detail.id);
    renderFacts(c.querySelector(".dfacts"), "container", ctr, false);
    renderTabBar(c.querySelector(".dtabs"), "container", ctr, () => c.querySelector("#dbody"), "dtab");
    return;
  }
  if (ui.view === "images" && ui.imgd) {
    const ref = ui.imgd.name;
    const img = (ui.images || []).find((i) => i.RepoTags?.includes(ref) || i.Id === ref);
    const target = { ref, Id: img?.Id || "", Size: img?.Size || 0 };
    renderFacts(c.querySelector(".dhead"), "image", target, true);
    renderTabBar(c.querySelector(".bl-tabs"), "image", target, null, "imgtab");
    return;
  }
  if (ui.view === "compose" && typeof cmp !== "undefined" && cmp.open && c.querySelector("#cmp-tabs")) {
    const target = { name: cmp.open };
    renderFacts(c.querySelector("#cmp-head"), "compose-project", target, true);
    renderTabBar(c.querySelector("#cmp-tabs"), "compose-project", target, () => c.querySelector("#cmp-tab"), "cmptab");
    return;
  }
  if (ui.view === "share") {
    renderShareProviders();
    return;
  }
  const tbl = c.querySelector("table[data-view]");
  if (tbl) {
    renderColumns(tbl, tbl.dataset.view);
    if (tbl.dataset.view === "containers") decorateShareCells(tbl);
  }
}

function decorateShareCells(tbl) {
  checkStopped();
  kiriChanged();
  const providers = shareProvs();
  if (!providers.length) return;
  tbl.querySelectorAll("tbody tr[data-key]").forEach((tr) => {
    const key = tr.dataset.key;
    const ctr = ctrOf(key);
    const name = ctr ? (ctr.Names?.[0] || key).replace(/^\//, "") : key;
    // Kiri's own cell stays (hidden) under ours, so a share that starts or stops redraws ours
    // even when the row itself isn't redrawn.
    const shBtn = tr.querySelector(".shc");
    const old = tr.querySelector(".shs");
    const all = liveShares(name);
    const hasPlugin = all.some((x) => x.way !== "kiri" && (isWayLive(x) || isWayWaiting(x)));
    if (!shBtn || shBtn.classList.contains("off") || (shBtn.classList.contains("wait") && !hasPlugin)) { old?.remove(); if (shBtn) shBtn.hidden = false; return; }
    const active = all.filter(isWayLive);
    const open = PS.pop?.name === name;
    const sig = JSON.stringify([all.map((x) => [x.way, x.url, x.state]), defaultWay(), shBtn.className, open && PS.pop.type]);
    const waiting = !active.length && all.some(isWayWaiting);
    const waitWord = all.some((x) => x.state === "stopping") ? "Disconnecting…" : "Sharing…";
    if (old && old.dataset.sig === sig) return;
    old?.remove();
    const wrap = document.createElement("span");
    wrap.className = `shs${waiting ? " wait" : active.length ? " live" : ""}${open ? " open" : ""}`;
    let go;
    if (waiting) {
      go = `<button type="button" class="go" data-pllive="${plEsc(name)}" title="${plEsc(waitWord)}"><i class="sh-spin"></i>${waitWord}</button>`;
    } else if (active.length) {
      const ways = [...new Set(active.map((x) => x.way))];
      go = `<button type="button" class="go" data-pllive="${plEsc(name)}" title="${plEsc(active.map((x) => x.url).filter(Boolean).join(", "))}"><span class="marks">${ways.map((w) => (w === "kiri" ? (typeof shSvg === "function" ? shSvg("globe") : ic("globe")) : tileMark(w, 14))).join("")}</span>${ways.length > 1 ? "" : `<span class="led"></span>`}<span class="w">Live</span>${active.length > 1 ? `<span class="n">×${active.length}</span>` : ""}</button>`;
    } else {
      // With more than one way to share, Share opens the choice (the default way already chosen in it)
      // instead of starting. With Kiri Share alone it keeps Kiri's own action (share now, or publish
      // the port first).
      const attrs = shareWays().filter(offered).length > 1 ? `data-plpick="${plEsc(name)}" aria-haspopup="dialog" title="Choose how to share"`
        : [...shBtn.attributes].filter((x) => x.name.startsWith("data-") || x.name === "title" || x.name === "aria-label").map((x) => `${x.name}="${plEsc(x.value)}"`).join(" ");
      go = `<button type="button" class="go" ${attrs}>${ic("globe")}Share</button>`;
    }
    wrap.dataset.sig = sig;
    wrap.innerHTML = `${go}<button type="button" class="pick${open && PS.pop.type === "pick" ? " on" : ""}" data-plpick="${plEsc(name)}" aria-label="${all.length ? "Share on another way" : "Choose how to share"}" title="${all.length ? "Share on another way" : "Choose how to share"}">${ic("caret")}</button>`;
    shBtn.hidden = true;
    shBtn.after(wrap);
  });
}

/* ---------- The share picker and the live popover (design: cloudflare-share-on-containers) ---------- */
const PL_FAST_MS = 120000;
const isWayLive = (x) => (x.way === "kiri" ? x.state === "live" : x.state === "live" && !!x.url);
const isWayWaiting = (x) => x.state === "starting" || x.state === "stopping" || (x.way !== "kiri" && !x.url);
const PS = { pop: null, pick: null, preview: {}, copied: "", started: {}, stopping: {}, pollT: 0, fastUntil: 0, waitStop: [] };
// The window hears about plugins' shares only when it asks for the plugin list: every second for a
// while after a share starts or stops (and while one is starting), every 10 s while one is live.
function plPoll(kick = false) {
  clearTimeout(PS.pollT);
  if (kick) PS.fastUntil = Date.now() + PL_FAST_MS;
  const all = Object.values(P.shareTunnels).flat();
  const fast = Date.now() < PS.fastUntil && (kick || all.some((t) => t.state !== "live" || !t.url));
  if (!fast && !all.length) return;
  PS.pollT = setTimeout(() => { sendPlugin("list"); plPoll(); }, fast ? 1000 : 10000);
}
const bareHost = (u) => String(u || "").replace(/^https?:\/\//i, "").replace(/\/.*$/, "");
// Every way to share: Kiri Share, then each enabled plugin's share places.
function shareWays() {
  const ways = [{ id: "kiri", name: "Kiri Share", short: "Kiri Share" }];
  for (const p of shareProvs()) for (const s of p.places.share) {
    ways.push({ id: `${p.id}|${s.name}`, pid: p.id, sname: s.name, p, name: (p.places.share.length > 1 ? s.label : p.name) || s.label, short: s.label || p.name,
      opts: (s.options || []).map((k) => (p.settings || []).find((f) => f.key === k)).filter((f) => f && f.type !== "secret") });
  }
  return ways;
}
const wayById = (id) => shareWays().find((w) => w.id === id);
// A way's mark as a coloured tile, white on its colour (Kiri Share: the globe on blue).
function tileMark(id, size = 16) {
  const r = Math.max(3, Math.round(size * .26)), pad = Math.round(size * .18), inner = size - pad * 2;
  const tile = (bg, svg) => `<span class="pmk" style="width:${size}px;height:${size}px;border-radius:${r}px;background:${bg}">${svg.replace("<svg", `<svg width="${inner}" height="${inner}"`)}</span>`;
  if (id === "kiri") return tile("var(--blue)", `<svg viewBox="0 0 256 256"><path d="${PH.globe}"/></svg>`);
  const w = wayById(id) || shareWays().find((x) => x.pid === id);
  const m = w?.p?.mark || {};
  const col = /^#[0-9a-f]{6}$/i.test(String(m.colour || "")) ? m.colour : "#5E6773";
  const path = typeof m.svg === "string" && /^<path d="[MmLlHhVvCcSsQqTtAaZz0-9.,\-+eE ]+"\/>$/.test(m.svg) ? m.svg : "";
  if (path) return tile(col, `<svg viewBox="${plEsc(m.vb || "0 0 24 24")}">${path}</svg>`);
  return `<span class="pmk" style="width:${size}px;height:${size}px;border-radius:${r}px;background:${col};font:800 ${Math.round(size * .46)}px var(--ui-font)">${plEsc((m.letters || "P").slice(0, 2))}</span>`;
}
function defaultWay() {
  try { const d = localStorage.getItem("kiri.share.default") || "kiri"; return d === "kiri" || wayById(d) ? d : "kiri"; } catch { return "kiri"; }
}
// Live shares of one container, Kiri Share's and the plugins', in one list.
function liveShares(name) {
  const out = [];
  const k = typeof shFor === "function" ? shFor(name) : null;
  if (k && (k.state === "live" || k.state === "stopping")) out.push({ way: "kiri", state: k.state, id: k.id, url: k.url || "", up: k.liveAt && typeof shFor2 === "function" ? shFor2(Date.now() - k.liveAt) : "", kiri: k, port: typeof shPortOf === "function" ? shPortOf(k.target) || "" : "" });
  for (const t of P.shareTunnels[name] || []) {
    const w = shareWays().find((x) => x.pid === t.pluginId);
    out.push({ way: w ? w.id : t.pluginId, pid: t.pluginId, url: t.url || "", state: t.state, port: t.hostPort, up: "" });
  }
  return out;
}
const pubPorts = (c) => [...new Set((c?.Ports || []).filter((x) => x.PublicPort && x.Type === "tcp").map((x) => x.PublicPort))];
const portInside = (c, hp) => (c?.Ports || []).find((x) => x.PublicPort === hp && x.Type === "tcp")?.PrivatePort || "";
// A plugin way's options in the picker are its own settings that its share entry lists
// (`options` in [adds] share, api/plugins.md §8); they start at the plugin's saved values.
const optVal = (f) => f.value ?? f.default ?? f.choices?.[0] ?? "";
const choiceLabel = (c) => { const x = String(c); return x.charAt(0).toUpperCase() + x.slice(1); };
function wayVals(w) {
  const fresh = () => Object.fromEntries((w?.opts || []).map((f) => [f.key, optVal(f)]));
  if (!PS.pick) return fresh();
  return PS.pick.vals[w.id] || (PS.pick.vals[w.id] = fresh());
}
const pvKeyFor = (name, w, vals) => `${name}|${w.id}|${JSON.stringify(vals)}|${PS.pick?.port || 0}`;
const pvKey = (name, w) => pvKeyFor(name, w, wayVals(w));
// The values to ask the plugin about: the current ones, and each other choice of its choice options.
const pvAsks = (w) => { const v = wayVals(w); return [v, ...(w.opts || []).filter((f) => f.type === "choice" && (f.choices || []).length <= 4).flatMap((f) => f.choices.filter((c) => c !== v[f.key]).map((c) => ({ ...v, [f.key]: c })))]; };
function optCtl(f, v, said = () => null) {
  const k = plEsc(f.key);
  if (f.type === "switch") return `<button type="button" class="sw" role="switch" aria-checked="${!!v}" aria-label="${plEsc(f.label)}" data-plopt="${k}" data-plval="${!v}"></button>`;
  if (f.type === "choice" && (f.choices || []).length <= 4) return `<div class="seg">${f.choices.map((c) => { const no = said(c)?.ok === false; return `<button type="button" class="${c === v ? "on" : ""}" aria-pressed="${c === v}" data-plopt="${k}" data-plval="${plEsc(c)}"${no ? ` disabled title="${plEsc(said(c).note || "Not available")}"` : ""}>${plEsc(choiceLabel(c))}</button>`; }).join("")}</div>`;
  if (f.type === "choice") return `<select class="field" data-ploptin="${k}" aria-label="${plEsc(f.label)}">${f.choices.map((c) => `<option value="${plEsc(c)}" ${c === v ? "selected" : ""}>${plEsc(choiceLabel(c))}</option>`).join("")}</select>`;
  return `<input class="field" data-ploptin="${k}" value="${plEsc(v ?? "")}" spellcheck="false" autocomplete="off" aria-label="${plEsc(f.label)}">`;
}

// What the picker lists as shared: everything live, and a Kiri Share link that is still coming up.
function pickShares(name) {
  const out = liveShares(name);
  if (out.some((x) => x.way === "kiri")) return out;
  const k = typeof shFor === "function" ? shFor(name) : null;
  if (sh.starting.has(name) || k) out.unshift({ way: "kiri", state: "starting", id: k?.id || "", url: "", up: "" });
  return out;
}
// Kiri Share's own events don't pass through here: when its state for the open window's container
// changes from what the window was last drawn with (PS.pop.ksig, set by openPop), it is drawn again.
const kiriSig = (name) => { const k = typeof shFor === "function" ? shFor(name) : null; return `${sh.starting.has(name)}|${k?.id || ""}|${k?.state || ""}|${k?.url || ""}`; };
function kiriChanged() {
  if (!PS.pop) return;
  const sig = kiriSig(PS.pop.name);
  if (PS.pop.ksig === sig) return;
  PS.pop.ksig = sig;
  drawPop();
}
// Opens the picker or the live window on a container. Whatever an earlier window was waiting to
// show itself (a Kiri Share link, instead of the "You're sharing" window) is no longer its to show.
function openPop(type, name, anchor) {
  sh.inPicker.clear();
  PS.pop = { type, name, anchor, ksig: kiriSig(name) };
}
function openPicker(name, anchor) {
  const prefix = `${name}|`;
  for (const k of Object.keys(PS.preview)) if (k.startsWith(prefix)) delete PS.preview[k];
  const c = ctrOf(name), ports = pubPorts(c);
  const live = pickShares(name).map((x) => x.way);
  const free = shareWays().filter((w) => !live.includes(w.id) && offered(w));
  const def = defaultWay();
  // With nothing shared yet the default way comes chosen; once something is live, sharing another way is the person's pick.
  // The rows keep the order they open in (what's live first), so starting or stopping one never moves the others.
  PS.pick = { way: live.length ? null : free.some((w) => w.id === def) ? def : (free[0]?.id || ""), port: ports[0] || 0, vals: {}, pw: false, code: "", portMenu: false, always: false, order: [...live, ...free.map((w) => w.id)] };
  openPop("pick", name, anchor);
  drawPop();
  for (const x of free) if (x.pid) previewWay(name, x);
}
function previewWay(name, w) {
  const c = ctrOf(name), target = c ? toTargetPayload("container", c) : { kind: "container", name };
  for (const vals of pvAsks(w)) {
    const key = pvKeyFor(name, w, vals);
    if (PS.preview[key]) continue;
    const entry = (PS.preview[key] = { loading: true });
    const done = (r) => { if (PS.preview[key] !== entry) return; PS.preview[key] = { url: r?.url || "", note: r?.note || "", ok: r?.ok !== false }; settleWay(name, w); if (PS.pop?.type === "pick") drawPop(); };
    callJob(w.pid, { kind: "share.preview", target, values: { ...vals, port: PS.pick?.port || 0 } }).then(done, () => done(null));
  }
}
// A choice the plugin says can't be used yet (one needing a setting filled in first, say) gives way to one it can.
function settleWay(name, w) {
  if (!PS.pick) return;
  const v = wayVals(w);
  for (const f of w.opts || []) {
    if (f.type !== "choice" || PS.preview[pvKeyFor(name, w, v)]?.ok !== false) continue;
    const ok = (f.choices || []).find((c) => PS.preview[pvKeyFor(name, w, { ...v, [f.key]: c })]?.ok === true);
    if (ok) { v[f.key] = ok; previewWay(name, w); }
  }
}
function pickHTML(name) {
  const c = ctrOf(name), p = PS.pick, ports = pubPorts(c), live = pickShares(name);
  // A way that went live while the picker was open is no longer the choice.
  if (live.some((x) => x.way === p.way)) p.way = null;
  const liveOpt = (w, x) => {
    const url = x.url ? (x.url.startsWith("http") ? x.url : `https://${x.url}`) : "";
    const stopping = x.state === "stopping";
    const starting = !stopping && (x.state === "starting" || (x.way !== "kiri" && !url));
    const liveRow = !stopping && !starting;
    // A Kiri Share link has no id to stop it by until Kiri Cloud has answered.
    const stopBtn = x.way === "kiri" && !x.id ? "" : `<button type="button" class="ln red" data-plstop="${plEsc(w.id)}|${plEsc(name)}|${plEsc(x.id || "")}">${ic("stop")}Stop sharing</button>`;
    const acts = stopping
      ? `<span class="ln wait"><i class="sh-spin"></i>Disconnecting…</span>`
      : starting
        ? `<span class="ln wait"><i class="sh-spin"></i>Sharing…</span>${stopBtn}`
        : `${url ? `<button type="button" class="ln" data-plcopy="${plEsc(url)}">${PS.copied === url ? ic("check") : ic("copy")}${PS.copied === url ? "Copied" : "Copy"}</button><button type="button" class="ln" ${x.pid ? `data-plopen="${plEsc(url)}" data-plowner="${plEsc(x.pid)}"` : `data-plshopen="${plEsc(x.id)}"`}>${ic("arrowupright")}Open</button>` : ""}${stopBtn}`;
    return `<div class="opt live"><span class="rd">${liveRow ? `<span class="led"></span>` : ""}</span><div class="tx">
      <div class="t">${tileMark(w.id, 16)}${plEsc(w.name)}${liveRow ? `<span class="tag">Live</span>` : ""}${x.up && liveRow ? `<span class="up">up ${plEsc(x.up)}</span>` : ""}</div>
      ${url && !liveRow ? `<div class="a">${plEsc(bareHost(url))}</div>` : url ? `<button type="button" class="a lk" ${x.pid ? `data-plopen="${plEsc(url)}" data-plowner="${plEsc(x.pid)}"` : `data-plshopen="${plEsc(x.id)}"`} title="Open ${plEsc(url)}">${plEsc(bareHost(url))}</button>` : `<div class="d">Starting…</div>`}
      <div class="acts">${acts}</div></div></div>`;
  };
  const opt = (w) => {
    const on = p.way === w.id;
    let addr, desc, extra;
    if (w.id === "kiri") {
      addr = `${name}-….runkiri.cloud`;
      desc = "Free · on in a second · password if you want one";
      if (p.pw && !p.code && typeof shGenPasscode === "function") p.code = shGenPasscode();
      const lock = typeof shSvg === "function" ? shSvg("lock") : ic("lock");
      extra = `<div class="optx"><div class="sh-pw sh-dlg-pw${p.pw ? " on" : ""}">
        <label class="sh-pw-chk"><input type="checkbox" data-plpw${p.pw ? " checked" : ""}><span>${lock} Require password</span></label>
        ${p.pw ? `<div class="sh-dlg-pwrow"><input class="field mono sh-pw-input" data-plcode type="text" dir="ltr" spellcheck="false" autocomplete="off" value="${plEsc(p.code)}" placeholder="Passcode or user:password" aria-label="Passcode or user:password"><button type="button" class="btn sm" data-plregen title="Generate new passcode" aria-label="Generate new passcode">${typeof shSvg === "function" ? shSvg("regen") : ic("arrowclockwise")}</button><button type="button" class="btn sm" data-plcopy="${plEsc(p.code)}" data-plcodecopy>${PS.copied === p.code && p.code ? "Copied" : "Copy"}</button></div>` : ""}</div>
        <p class="pl-pwnote" aria-live="polite">${p.pw ? "Visitors will need this passcode to open the link." : "Anyone with the link can open it while Kiri is running."}</p></div>`;
    } else {
      const vals = wayVals(w), pv = PS.preview[pvKey(name, w)];
      addr = pv?.url ? bareHost(pv.url) : "…";
      desc = pv?.note || "";
      // Only an address that is live is a link (in its live row); the one a share would get is plain text.
      const all = { ...Object.fromEntries((w.p.settings || []).map((f) => [f.key, optVal(f)])), ...vals };
      const rows = w.opts.filter((f) => settingVisible(f, all)).map((f) => `<div class="l"><span>${plEsc(f.label)}</span>${optCtl(f, vals[f.key], (c) => PS.preview[pvKeyFor(name, w, { ...vals, [f.key]: c })])}</div>`).join("");
      extra = `<div class="optx kv">${rows}
        <div class="l"><span>Address</span><div class="purl"><div class="a">${plEsc(addr)}</div>${desc ? `<div class="d${pv?.ok === false ? " warn" : ""}">${plEsc(desc)}</div>` : ""}</div></div></div>`;
      if (on) { addr = ""; desc = ""; }
    }
    return `<div class="opt ${on ? "on" : ""}" data-plway="${plEsc(w.id)}"><span class="rd"></span><div class="tx"><div class="t">${tileMark(w.id, 16)}${plEsc(w.name)}</div>${addr ? `<div class="a">${plEsc(addr)}</div>` : ""}${desc ? `<div class="d">${plEsc(desc)}</div>` : ""}</div></div>${on ? extra : ""}`;
  };
  const ways = shareWays(), liveWays = ways.filter((w) => live.some((x) => x.way === w.id)), free = ways.filter((w) => !liveWays.includes(w) && offered(w));
  const way = wayById(p.way);
  // Each way stays on the line it opened on. The two headings show only while everything live sits
  // above everything free; a way that starts lower down turns live where it is, with no headings.
  const at = (w) => { const i = (p.order || []).indexOf(w.id); return i < 0 ? 1e6 : i; };
  const inOrder = [...ways].sort((a, b) => at(a) - at(b)), isLive = (w) => liveWays.includes(w);
  const split = liveWays.length && inOrder.every((w, i) => isLive(w) === i < liveWays.length);
  const row = (w) => (isLive(w) ? liveOpt(w, live.find((x) => x.way === w.id)) : opt(w));
  const rowsHTML = split
    ? `<div class="sec">Live now</div>${inOrder.filter(isLive).map(row).join("")}${free.length ? `<div class="sec">Share another way</div>` : ""}${inOrder.filter((w) => !isLive(w)).map(row).join("")}`
    : inOrder.map(row).join("");
  return `<div class="ph2"><span class="t">Share ${plEsc(name)}</span>${ports.length ? `<span class="pdd"><button type="button" class="port dd${p.portMenu ? " on" : ""}" data-plportmenu aria-haspopup="listbox" aria-expanded="${p.portMenu}" title="Choose the port to share">port ${p.port}${ic("caret")}</button>${p.portMenu ? `<div class="pmenu" role="listbox">${ports.map((x) => `<button type="button" role="option" aria-selected="${x === p.port}" class="${x === p.port ? "on" : ""}" data-plportpick="${x}"><span class="ck">${x === p.port ? ic("check") : ""}</span><span class="mono">${x}</span>${portInside(c, x) ? `<span class="in">→ ${portInside(c, x)} in the container</span>` : ""}</button>`).join("")}${ports.length === 1 ? `<div class="pm-note">Publish more ports on the container to share them.</div>` : ""}</div>` : ""}</span>` : ""}</div>
    <div class="pbody">${rowsHTML}</div>
    <div class="pf">${way ? `<label data-plalways><span class="chk ${p.always ? "on" : ""}"></span>Share on ${plEsc(way.short)} by default</label>` : `<label style="cursor:default">${free.length ? "Choose another way to share it too" : "Everything is shared"}</label>`}
      <button type="button" class="btn sm" data-plclose>Cancel</button><button type="button" class="btn sm primary" data-plsharego="${plEsc(name)}" ${way && !(way.pid && PS.preview[pvKey(name, way)]?.ok === false) ? "" : "disabled"}>Share</button></div>`;
}
function liveHTML(name) {
  const live = liveShares(name);
  const rows = live.map((s) => {
    const w = wayById(s.way);
    const url = s.url ? (s.url.startsWith("http") ? s.url : `https://${s.url}`) : "";
    return `<div class="lv"><div class="h">${tileMark(s.way, 18)}${s.state === "stopping" ? `Disconnecting from ${plEsc(w?.short || "Kiri Share")}…<i class="sh-spin"></i>` : url ? `Live on ${plEsc(w?.short || "Kiri Share")}<span class="led"></span>` : `Sharing on ${plEsc(w?.short || "Kiri Share")}…<i class="sh-spin"></i>`}<span class="sp"></span>${s.up ? `<span class="up">up ${plEsc(s.up)}</span>` : ""}</div>
      <div class="url"><span>${url ? plEsc(url) : "Starting…"}</span>${url ? `<button type="button" class="ib" data-plcopy="${plEsc(url)}" title="Copy">${PS.copied === url ? ic("check") : ic("copy")}</button><button type="button" class="ib" ${s.pid ? `data-plopen="${plEsc(url)}" data-plowner="${plEsc(s.pid)}"` : `data-plshopen="${plEsc(s.id)}"`} title="Open">${ic("arrowupright")}</button>` : ""}</div>
      <dl class="kv">${s.port ? `<dt>Port</dt><dd>${plEsc(String(s.port))}</dd>` : ""}${(w?.opts || []).filter((f) => PS.started[`${name}|${w.id}`]?.[f.key] !== undefined && f.type !== "text").map((f) => { const v = PS.started[`${name}|${w.id}`][f.key]; return `<dt>${plEsc(f.label)}</dt><dd>${plEsc(f.type === "switch" ? (v ? "On" : "Off") : choiceLabel(v))}</dd>`; }).join("")}<dt>Who can open it</dt><dd>${s.kiri?.protected ? "People with the passcode" : "Anyone with the link"}</dd></dl>
      <div class="btns"><button type="button" class="btn sm danger" data-plstop="${plEsc(s.way)}|${plEsc(name)}|${plEsc(s.id || "")}"${s.state === "stopping" ? " disabled" : ""}>${s.state === "stopping" ? `<i class="sh-spin"></i>Disconnecting…` : `${ic("stop")}Stop sharing`}</button><span class="sp"></span>${s.pid ? `<button type="button" class="btn sm" data-plgo="settings" data-plowner="${plEsc(s.pid)}">${ic("sliders")}${plEsc(w?.short || "")} settings</button>` : `<button type="button" class="btn sm" data-shmodal="${plEsc(s.id)}">More…</button>`}</div></div>`;
  }).join("");
  const more = shareWays().some((w) => offered(w) && !live.some((x) => x.way === w.id));
  return `${rows}${more ? `<div class="more2" style="border-top:1px solid var(--line)"><span style="flex:1">Share this port another way too</span><button type="button" class="btn sm" data-plpick="${plEsc(name)}">${ic("globe")}Share on…</button></div>` : ""}`;
}
function drawPop() {
  let m = document.getElementById("plpop");
  if (!PS.pop) { m?.remove(); return; }
  if (!m) { m = document.createElement("div"); m.id = "plpop"; m.className = "plpop"; m.setAttribute("role", "dialog"); document.body.append(m); }
  const pick = PS.pop.type === "pick";
  m.style.width = pick ? "372px" : "350px";
  const scrolled = m.querySelector(".pbody")?.scrollTop || 0;
  // A redraw (a status refresh comes every second while a share starts) keeps what is being typed.
  const act = document.activeElement, typing = act && m.contains(act) && act.matches("[data-plcode],[data-ploptin]") ? { sel: act.hasAttribute("data-plcode") ? "[data-plcode]" : `[data-ploptin="${CSS.escape(act.dataset.ploptin || "")}"]`, value: act.value, from: act.selectionStart, to: act.selectionEnd } : null;
  m.innerHTML = pick ? pickHTML(PS.pop.name) : liveHTML(PS.pop.name);
  if (typing) {
    const el = m.querySelector(typing.sel);
    if (el) { el.value = typing.value; el.focus({ preventScroll: true }); try { el.setSelectionRange(typing.from, typing.to); } catch {} }
  }
  const body = m.querySelector(".pbody");
  const sel = pick ? `.shs .pick[data-plpick="${CSS.escape(PS.pop.name)}"]` : `[data-pllive="${CSS.escape(PS.pop.name)}"]`;
  const a = document.querySelector(sel) || PS.pop.anchor;
  document.querySelectorAll(".shs.open").forEach((x) => x.classList.remove("open"));
  a?.closest?.(".shs")?.classList.add("open");
  if (pick) a?.closest?.(".shs")?.querySelector(".pick")?.classList.add("on");
  if (!a || !a.isConnected) { if (body) body.scrollTop = scrolled; return; }
  const r = a.getBoundingClientRect();
  // Sideways it hangs off the cell, not the button: the button moves when the cell's text changes.
  const cell = (a.closest?.(".shs") || a).getBoundingClientRect();
  // Where it opens is decided once: below the cell when it fits there (or there's more room below),
  // else above it. Later redraws keep that place, so a way that opens up its options never makes it
  // jump; what doesn't fit scrolls inside it. Resizing the window decides again.
  if (PS.pop.dy === undefined) {
    m.style.maxHeight = "";
    const h = m.offsetHeight, below = innerHeight - r.bottom - 18, above = Math.max(0, r.top - 18);
    PS.pop.dy = h <= below || below >= above ? r.bottom + 6 - r.top : -Math.min(h, above) - 6;
    PS.pop.dx = r.left - 30 - cell.left;
  }
  const top = Math.max(8, r.top + PS.pop.dy);
  m.style.top = `${top}px`;
  // The picker never runs past the window, nor over its own cell when it sits above it. The live
  // window has no scrolling part, so it keeps its own height.
  m.style.maxHeight = pick ? `${Math.max(0, Math.min(PS.pop.dy < 0 ? r.top - 6 : Infinity, innerHeight - 12) - top)}px` : "";
  m.style.left = `${Math.min(Math.max(8, cell.left + PS.pop.dx), innerWidth - m.offsetWidth - 8)}px`;
  if (body) body.scrollTop = scrolled;
}
// Shares whose Stop was pressed, until each has ended. With other shares still live the window stays
// open, since there may be more to stop; when the last one has gone, it closes.
function checkStopped() {
  const ended = PS.waitStop.filter((w) => !pickShares(w.name).some((x) => x.way === w.way));
  if (!ended.length) return;
  PS.waitStop = PS.waitStop.filter((w) => !ended.includes(w));
  if (!PS.pop || !ended.some((w) => w.name === PS.pop.name)) return;
  // The live window lists only what is live; the picker also a Kiri Share link still coming up.
  if (!(PS.pop.type === "live" ? liveShares : pickShares)(PS.pop.name).length) return closePop();
  // A plugin way that's free again says what address it would get.
  if (PS.pop.type === "pick") for (const e of ended) { const w = wayById(e.way); if (w?.pid && e.name === PS.pop.name) previewWay(e.name, w); }
  drawPop();
}
function closePop() { PS.waitStop = []; sh.inPicker.clear(); PS.pop = null; drawPop(); document.querySelectorAll(".shs .pick.on").forEach((b) => b.classList.remove("on")); document.querySelectorAll(".shs.open").forEach((b) => b.classList.remove("open")); }
// fromPicker: the picker's own Share button asked, so the picker stays open to show the address.
// Every other start (the cell, the container menu) closes whatever window is open.
function startShare(name, wayId, vals, port, pw, fromPicker = false) {
  fromPicker = fromPicker && PS.pop?.type === "pick" && PS.pop.name === name;
  if (!fromPicker) closePop();
  if (wayId === "kiri") {
    const c = ctrOf(name);
    const opts = pw || port ? { ...(pw ? { code: pw } : {}), ...(port ? { port } : {}) } : null;
    if (c && typeof shPub === "function" && !shPub(c) && typeof shPublishThen === "function") { closePop(); if (opts) sh.pendingOpts.set(name, opts); return shPublishThen(c, name); }
    // Signing in first has its own window; otherwise the picker stays and shows the link once it's live.
    const stay = fromPicker && PS.pick && sh.account?.signedIn;
    if (!stay) closePop();
    if (typeof shShare === "function") shShare(name, opts);
    if (stay) {
      // The picker shows the link, so Kiri's own "You're sharing" window stays shut this once.
      sh.inPicker.add(name);
      PS.pick.way = null; PS.pick.always = false;
      drawPop();
    }
    return;
  }
  const w = wayById(wayId);
  if (!w) return closePop();
  const arr = P.shareTunnels[name] || (P.shareTunnels[name] = []);
  if (!arr.some((x) => x.pluginId === w.pid)) arr.push({ pluginId: w.pid, label: w.short, state: "starting", at: Date.now() });
  // Shown in the live popover; with no values picked, the plugin goes by its own settings.
  PS.started[`${name}|${w.id}`] = { ...Object.fromEntries((w.opts || []).map((f) => [f.key, optVal(f)])), ...(vals || {}) };
  const c = ctrOf(name);
  runAction(w.pid, `share:${w.sname}`, c ? toTargetPayload("container", c) : { kind: "container", name }, { ...(vals || {}), ...(port ? { port } : {}) }).then((ok) => {
    if (ok) return;
    // It never started: its row (the one put here ahead of the plugin's own, or the plugin's own
    // "starting" one that has since replaced it) goes at once, not at the next refresh.
    P.shareTunnels[name] = (P.shareTunnels[name] || []).filter((x) => !(x.pluginId === w.pid && !x.url));
    plPoll(true);
    render();
    if (PS.pop) drawPop();
  });
  if (fromPicker && PS.pick) {
    PS.pick.always = false;
    // The way turns live on its own line; nothing else is chosen (or opened) until the person picks.
    PS.pick.way = null;
  }
  plPoll(true);
  render();
  if (PS.pop) drawPop();
}

function renderShareProviders() {
  const providers = shareProvs();
  if (!providers.length) {
    P.shareFilter = "";
    return;
  }
  if (P.shareFilter && !providers.some((p) => p.id === P.shareFilter)) {
    P.shareFilter = "";
  }
  const tabs = [
    { id: "", label: "Kiri Share", mark: "" },
    ...providers.map((p) => ({ id: p.id, label: p.places.share[0]?.label || p.name, mark: plMark(p, 13) })),
  ];
  $("ltabs").hidden = false;
  setHTML($("ltabs"), tabs.map((t) =>
    `<button class="ltab ${P.shareFilter === t.id ? "on" : ""}" aria-pressed="${P.shareFilter === t.id}" data-plshare="${plEsc(t.id)}" style="display:inline-flex;align-items:center;gap:6px">${t.mark}${plEsc(t.label)}</button>`
  ).join(""));

  if (!P.shareFilter) return;
  const p = P.byId[P.shareFilter];
  if (!p) return;
  const ck = `page:${p.id}:share`;
  const res = cachedJob(ck, p.id, { kind: "page", page: "share" });
  setHTML($("hright"), `${p.settings?.length ? `<button class="btn sm" data-plgo="settings" data-plowner="${plEsc(p.id)}">${ic("wrench")} Settings</button>` : ""}<button class="btn sm" data-plrefresh="${plEsc(ck)}">Refresh</button>`);
  if (res.state === "loading") {
    setHTML($("content"), `<div class="plbody"><p class="pltext">Loading ${plEsc(p.name)}…</p></div>`);
    return;
  }
  if (res.state === "err") {
    setHTML($("content"), `<div class="plbody"><div class="plnotice bad"><span>${plEsc(res.error)}</span><button class="btn sm" data-plrefresh="${plEsc(ck)}">Try again</button></div></div>`);
    return;
  }
  const d = res.data || {};
  $("subtitle").textContent = d.subtitle || "";
  setHTML($("content"), `<div class="plbody">${renderBlocks(d.blocks, p)}<div class="plby">${plMark(p, 12)}<span>Share provider: <b>${plEsc(p.name)}</b>${p.publisher ? `, by ${plEsc(p.publisher)}` : ""}.</span></div></div>`);
}

function renderFacts(host, kind, target, isHead) {
  if (!host || !target) return;
  host.querySelectorAll(isHead ? ".plheadfact" : ".plfact").forEach((e) => e.remove());
  const payload = toTargetPayload(kind, target);
  const tkey = payload.id || payload.ref || payload.name || "";
  for (const p of enabled()) {
    for (const f of (p.places?.facts || []).filter((x) => x.on === kind && matchesWhen(x.when, kind, target))) {
      const ck = `fact:${p.id}:${f.id}:${tkey}`;
      const res = cachedJob(ck, p.id, { kind: "fact", fact: f.id, target: payload });
      if (res.state !== "ok" || !res.data || !res.data.text) continue;
      const tone = TONE[res.data.tone] || "";
      if (isHead) {
        const at = host.querySelector(".spacer");
        at?.insertAdjacentHTML("beforebegin", `<span class="plheadfact ${tone}" title="${plEsc(p.name)}">${plMark(p, 12)}${plEsc(res.data.text)}</span>`);
      } else {
        const color = tone === "good" ? "var(--moss)" : tone === "warning" ? "var(--sun-text)" : tone === "bad" ? "var(--red-text)" : "";
        host.insertAdjacentHTML("beforeend", `<div class="plfact"><dt>${plMark(p, 12)}${plEsc(f.label || p.name)}</dt><dd><span style="${color ? `color:${color}` : ""}">${plEsc(res.data.text)}</span></dd></div>`);
      }
    }
  }
}

function renderTabBar(bar, kind, target, bodyOf, attr) {
  if (!bar || !target) return;
  bar.querySelectorAll("[data-pltab]").forEach((e) => e.remove());
  const list = enabled().flatMap((p) => (p.places?.tabs || []).filter((t) => t.on === kind && matchesWhen(t.when, kind, target)).map((t) => [p, t]));
  const spacer = bar.querySelector(".spacer");
  const isImg = attr === "imgtab";
  for (const [p, t] of list) {
    const key = `${p.id}|${t.id}`;
    const active = P.tab === key;
    const html = `<button ${isImg ? 'role="tab"' : ""} data-pltab="${plEsc(key)}" ${isImg ? `aria-selected="${active}"` : `aria-current="${active}"`}>${plMark(p, 13)}${plEsc(t.label.slice(0, 16))}</button>`;
    spacer ? spacer.insertAdjacentHTML("beforebegin", html) : bar.insertAdjacentHTML("beforeend", html);
  }
  if (!P.tab || !list.some(([p, t]) => P.tab === `${p.id}|${t.id}`)) { P.tab = null; return; }
  bar.querySelectorAll(`[data-${attr}]`).forEach((b) => (isImg ? b.setAttribute("aria-selected", "false") : b.setAttribute("aria-current", "false")));

  const [pid, tid] = P.tab.split("|");
  const p = P.byId[pid];
  const payload = toTargetPayload(kind, target);
  const tkey = payload.id || payload.ref || payload.name || "";
  const ck = `tab:${pid}:${tid}:${tkey}`;
  const res = cachedJob(ck, pid, { kind: "tab", tab: tid, target: payload });
  let inner = "";
  if (res.state === "loading") inner = `<p class="pltext">Loading…</p>`;
  else if (res.state === "err") inner = `<div class="plnotice bad"><span>${plEsc(res.error)}</span><button class="btn sm" data-plrefresh="${plEsc(ck)}">Try again</button></div>`;
  else inner = renderBlocks(res.data?.blocks, p);

  const html = `<div class="plbody" id="pl-tabbody">${inner}<div class="plby">${plMark(p, 12)}<span>Tab added by <b>${plEsc(p.name)}</b>${p.publisher ? `, by ${plEsc(p.publisher)}` : ""}.</span></div></div>`;
  if (bodyOf) {
    const body = bodyOf();
    if (body && body._plhtml !== html) { body.innerHTML = html; body._plhtml = html; }
  } else {
    let n = bar.nextElementSibling;
    while (n) { const nx = n.nextElementSibling; if (n.id !== "pl-tabbody") n.hidden = true; n = nx; }
    $("pl-tabbody")?.remove();
    bar.insertAdjacentHTML("afterend", html);
  }
}

function renderColumns(tbl, view) {
  const cols = enabled().flatMap((p) => (p.places?.columns || []).filter((c) => c.on === view && !P.hidden.has(`${p.id}:col:${view}`)).map((c) => [p, c]));
  tbl.querySelectorAll(".plcol").forEach((e) => e.remove());
  if (!cols.length) return;
  const headRow = tbl.querySelector("thead tr"), last = headRow?.lastElementChild;
  if (!last) return;
  for (const [p, c] of cols) {
    last.insertAdjacentHTML("beforebegin", `<th class="plcol" style="width:116px" data-plcolp="${plEsc(p.id)}" title="Added by ${plEsc(p.name)}. Right-click to hide."><span class="plth">${plMark(p, 12)}${plEsc(c.label.slice(0, 12))}</span></th>`);
  }
  const rows = [...tbl.querySelectorAll("tbody tr[data-key]")];
  const payloads = rows.map((tr) => {
    const k = tr.dataset.key;
    if (view === "containers") return toTargetPayload("container", ctrOf(k));
    const img = (ui.images || []).find((i) => (i.RepoTags?.[0] || i.Id) === k || i.Id === k);
    return toTargetPayload("image", { ref: k, Id: img?.Id || "", Size: img?.Size || 0 });
  }).filter(Boolean);

  const colData = cols.map(([p, c]) => {
    const sig = payloads.map((x) => x.id || x.ref).join(",");
    const ck = `col:${p.id}:${c.id}:${view}:${sig}`;
    return cachedJob(ck, p.id, { kind: "column", column: c.id, list: view, rows: payloads });
  });

  for (const tr of rows) {
    const key = tr.dataset.key, lastTd = tr.lastElementChild;
    if (!lastTd || tr.children.length < 3) continue;
    for (let i = 0; i < cols.length; i++) {
      const cells = colData[i].state === "ok" ? (colData[i].data?.cells || {}) : {};
      const v = cells[key];
      lastTd.insertAdjacentHTML("beforebegin", `<td class="plcol">${v && v.text ? `<span class="plbadge ${TONE[v.tone] || ""}">${plEsc(String(v.text).slice(0, 16))}</span>` : `<span class="muted">—</span>`}</td>`);
    }
  }
}

/* ---------- G: Plugins manager & collapsible plugin settings inside Settings ---------- */
function decorateSettings() {
  const tabs = document.querySelector(".settings .tabs");
  if (!tabs) return;
  tabs.querySelectorAll(".plside, .plset-sub, [data-plset]").forEach((e) => e.remove());
  if (!pluginsOn()) {
    if (P.set) { P.set = null; dropSecretsExcept(""); }
    return;
  }

  const pluginsActive = !!P.set;
  const mgrHtml = `<button data-plset="__manager__" ${pluginsActive ? 'aria-current="true"' : ""} style="display:flex;align-items:center;gap:9px">${ic("plug")}<span>Plugins</span>${enabled().length ? `<span class="count" style="margin-inline-start:auto;color:var(--faint);font-size:var(--fs-small)">${enabled().length}</span>` : ""}</button>`;

  const aboutBtn = tabs.querySelector('[data-stab="about"]');
  if (aboutBtn) aboutBtn.insertAdjacentHTML("beforebegin", mgrHtml);
  else tabs.insertAdjacentHTML("beforeend", mgrHtml);

  if (!P.set) { dropSecretsExcept(""); return; }
  const body = document.querySelector(".settings-body");
  if (!body) return;
  tabs.querySelectorAll("[data-stab]").forEach((b) => b.removeAttribute("aria-current"));
  if (P.set === "__manager__") {
    dropSecretsExcept("");
    body.innerHTML = managerHTML(P.mgrTab || "installed");
    return;
  }
  const installed = P.byId[P.set];
  const p = installed || P.catalog.find((x) => x.id === P.set);
  if (!p) { P.set = null; dropSecretsExcept(""); return; }
  // A typed secret stays on the Settings tab of its own plugin.
  dropSecretsExcept(installed && P.ptab === "settings" ? p.id : "");
  body.innerHTML = pluginPageHTML(p, !!installed);
  // A typed secret goes into the field itself, never into the page's markup.
  const d = P.draft[p.id] || {};
  for (const el of body.querySelectorAll("input[data-plsecret]")) el.value = d[el.dataset.plfield] || "";
}

/* ---------- N: Notices, Install prompt, Checks dialog ---------- */
function showNotice(pid, text, tone, button) {
  const p = P.byId[pid] || { name: "Kiri", mark: { letters: "K", colour: "#E0B420" } };
  const el = document.createElement("div");
  el.className = `toast ${tone === "bad" ? "error" : "ok"} pltoast`;
  el.setAttribute("role", "status");
  const ms = 7000;
  el.style.setProperty("--life", `${ms}ms`);
  el.innerHTML = `<div class="yard" aria-hidden="true" style="display:grid;place-items:center">${plMark(p, 22)}</div>
    <div class="txt"><div class="plth">${plEsc(p.name)}<small>plugin</small></div><div>${plEsc(String(text || "").slice(0, 120))}</div>
    ${button ? `<div class="dg-tacts"><button class="lnk" data-plgo="${plEsc(button.go || "")}" data-plowner="${plEsc(pid)}">${plEsc(button.label)}</button></div>` : ""}</div><div class="life"></div>`;
  $("toasts")?.append(el);
  if (typeof retire === "function") retire(el, ms);
}

function openDialog(html) {
  $("pldlg")?.remove();
  const s = document.createElement("div");
  s.className = "scrim";
  s.id = "pldlg";
  s.innerHTML = html;
  s.addEventListener("click", (ev) => {
    if (ev.target === s || ev.target.closest("[data-plclose]")) {
      if (s.querySelector("[data-plloading]")) P.promptReq++;
      s.remove();
    }
  });
  document.body.append(s);
}

function showInstallLoading(p, req) {
  openDialog(`<div class="plprompt" role="dialog" aria-modal="true" data-plloading="${req}">
    <div class="h">${plMark(p, 40)}<div><h3>Fetching ${plEsc(p.name || p.id || "plugin")}…</h3><p>Downloading and verifying bundle from the Kiri Plugin Directory…</p></div></div>
    <div class="f"><span class="grow"></span><button class="btn" data-plclose>Cancel</button></div>
  </div>`);
}

function showInstallPrompt(p, sourcePath, dirId = "") {
  const runs = p.runs === "container" ? "runs in a locked-down container" : p.runs === "wasm" ? "runs as WebAssembly, in a sandbox" : "static plugin";
  const trust = isVerified(p) ? "verified" : p.signed ? "signed, publisher not confirmed" : "unverified";
  const pub = p.publisher ? `${plEsc(p.publisher)} (${trust})` : "local (unverified)";
  const canInstall = !!(sourcePath || dirId);
  openDialog(`<div class="plprompt" role="dialog" aria-modal="true">
    <div class="h">${plMark(p, 40)}<div><h3>Install ${plEsc(p.name)}?</h3><p>By ${pub} · ${plEsc(p.version || "")} · ${runs}</p></div></div>
    <div class="lbl">It will be able to</div>
    <ul>${(p.perms || []).map((t) => `<li>${ic("plug")}<span>${plEsc(t)}</span></li>`).join("")}</ul>
    <div class="sep"></div>
    <div class="f"><span class="grow">Never: remove containers, read files, the Docker socket or other plugins.</span>
      <button class="btn" data-plclose>Cancel</button>
      ${canInstall ? `<button class="btn primary" data-plinstall="${plEsc(sourcePath)}" data-plid="${plEsc(dirId)}" data-plsha="${plEsc(p.digest || "")}" data-plclose>Install</button>` : `<button class="btn primary" data-plclose>Done</button>`}
    </div></div>`);
}

function showChecks(hook, ref, verb, answers, onProceed) {
  const block = answers.find((a) => a.answer === "block");
  openDialog(`<div class="plcheck" role="alertdialog" aria-modal="true">
    <h3>${block ? `${plEsc(verb)} stopped` : `${plEsc(verb)} ${plEsc(ref)}?`}</h3>
    ${answers.map((a) => {
      const p = P.byId[a.plugin_id] || { name: a.plugin_name || a.plugin_id, mark: { letters: "PL", colour: "#5E6773" } };
      return `<div class="why ${plEsc(a.answer)}">${plMark(p, 20)}<div><b>${plEsc(p.name)} ${a.answer === "block" ? "blocked it" : "warns"}</b><div class="muted" style="margin-top:2px">${plEsc(a.reason)}</div></div></div>`;
    }).join("")}
    <div class="f">${block
      ? `<button class="btn" data-plclose>Close</button><button class="btn" data-plproceed data-plclose>${plEsc(verb)} anyway</button>`
      : `<button class="btn" data-plclose>Cancel</button><button class="btn primary" data-plproceed data-plclose>${plEsc(verb)}</button>`}</div></div>`);
  if (onProceed) {
    $("pldlg")?.querySelector("[data-plproceed]")?.addEventListener("click", onProceed, { once: true });
  }
}

/* ---------- Navigation (`go` destinations) ---------- */
function navigate(go, ownerId) {
  if (!go) return;
  closePanel();
  if (typeof closeMenu === "function") closeMenu();
  document.querySelector(".plsubmenu")?.remove();

  const idx = go.indexOf(":");
  const kind = idx >= 0 ? go.slice(0, idx) : go;
  const arg = idx >= 0 ? go.slice(idx + 1) : "";

  if (kind === "settings") {
    show("settings");
    return openPlugin(ownerId || arg, "settings");
  }
  if (kind === "plugins") {
    return openPluginPage(arg ? `plugins:${arg}` : "plugins");
  }
  if (kind === "page") {
    const pid = ownerId || arg.split(":")[0];
    return openPluginPage(arg && arg !== "main" ? `${pid}:${arg}` : pid);
  }
  if (kind === "view") {
    const [v, filter] = arg.split(":");
    if (v === "share") {
      P.shareFilter = filter || "";
      show("share");
      render();
      return;
    }
    if (["containers", "compose", "images", "volumes", "networks"].includes(v)) return show(v);
    return;
  }
  if (kind === "container") { if (typeof openDetail === "function") { openDetail(arg); render(); } return; }
  if (kind === "image") { show("images"); ui.imgd = { name: arg, tab: "layers" }; render(); return; }
  if (kind === "project") { show("compose"); if (typeof cmpOpen === "function") cmpOpen(arg); render(); return; }
  if (kind === "url") {
    if (arg.startsWith("https://") && ownerId) sendPlugin("open", ownerId, { url: arg });
    return;
  }
  if (kind === "action" && ownerId) {
    runAction(ownerId, arg, null, null);
  }
}

function showPluginModal(pluginId, modal) {
  const p = P.byId[pluginId] || { id: pluginId, name: pluginId };
  openDialog(`<div class="plmodal" role="dialog" aria-modal="true">
    <div class="mh">${plMark(p, 24)}<div><h3>${plEsc(modal.title || p.name)}</h3>${modal.subtitle ? `<small>${plEsc(modal.subtitle)}</small>` : ""}</div><button type="button" class="btn sm x" data-plclose aria-label="Close">✕</button></div>
    <div class="plbody" style="padding-bottom:0">${renderBlocks(modal.blocks, p)}<div class="plby">${plMark(p, 12)}<span>Drawn by <b>${plEsc(p.name)}</b> (plugin)</span></div></div>
  </div>`);
}

// Resolves true when the action ran, false when it didn't (it failed, and said so, or asked for input first).
function runAction(pluginId, actionId, target, values) {
  return callJob(pluginId, { kind: "action", action: actionId, target: target || null, ...(values ? { values } : {}) }).then(
    (res) => {
      // It asked for something first: nothing has started yet.
      if (res?.modal) { showPluginModal(pluginId, res.modal); return false; }
      if (res?.closeModal !== false && values) $("pldlg")?.remove();
      if (res?.toast) showNotice(pluginId, res.toast.text, res.toast.tone);
      if (res?.refresh) { invalidateCache(`page:${pluginId}:`); invalidateCache(`tab:${pluginId}:`); render(); }
      if (res?.open && !String(res.open).startsWith("url:")) navigate(res.open, pluginId);
      return true;
    },
    (err) => { showNotice(pluginId, String(err?.message || err || "Action failed"), "bad"); return false; }
  );
}

function readFormValues(form) {
  const out = {};
  for (const el of form.querySelectorAll("[data-plfield]")) {
    const k = el.dataset.plfield;
    if (el.hasAttribute("data-plswitch")) {
      out[k] = el.getAttribute("aria-checked") === "true";
    } else if (el.dataset.plsecret === "1") {
      if (el.value) out[k] = el.value;
    } else if (el.type === "number") {
      out[k] = el.value === "" ? 0 : Number(el.value);
    } else {
      out[k] = el.value;
    }
  }
  return out;
}

/* ---------- Hook into Kiri's core render / show / menu functions ---------- */
const renderStatus0 = window.renderStatus;
window.renderStatus = function () {
  renderStatus0?.();
  renderStatusNotes();
};

const showMenu0 = window.showMenu;
window.showMenu = function (button, items) {
  showMenu0?.(button, items);
  const menu = document.querySelector(".menu");
  if (!menu || !button) return;
  const id = button.dataset?.more, project = button.dataset?.project || button.dataset?.gmore;
  const kind = project ? "compose-project" : id ? "container" : button.dataset?.plimg ? "image" : null;
  if (!kind) return;
  const target = kind === "container" ? ctrOf(id) : kind === "compose-project" ? { name: project } : { ref: button.dataset.plimg };
  decorateMenu(menu, kind, target);
};

const render0 = window.render;
window.render = function () {
  if (P.page) {
    window.renderStatus();
    document.querySelectorAll("aside nav button[data-view]").forEach((b) => b.removeAttribute("aria-current"));
    drawPluginPage();
    renderSidebar();
    return;
  }
  render0?.();
  decorateView();
};

const show0 = window.show;
window.show = function (view) {
  P.page = null;
  P.tab = null;
  if (view !== "settings") { P.set = null; dropSecretsExcept(""); }
  closePanel();
  return show0?.(view);
};

const renderSettings0 = window.renderSettings;
window.renderSettings = function () {
  const keep = keepSettingsFocus();
  renderSettings0?.();
  decorateSettings();
  keep?.();
};

/* ---------- Delegated click, submit, and contextmenu handlers ---------- */
document.addEventListener("change", (ev) => {
  if (!ev.target.matches?.("#plpop [data-plpw]") || !PS.pick) return;
  PS.pick.pw = ev.target.checked; drawPop();
  if (PS.pick.pw) document.querySelector("#plpop [data-plcode]")?.select();
});
document.addEventListener("input", (ev) => { if (ev.target.matches?.("#plpop [data-plcode]") && PS.pick) PS.pick.code = ev.target.value; });
// A plugin way's option changed in the picker: keep it, ask the plugin for the address again.
function setOpt(key, raw) {
  const w = wayById(PS.pick?.way), f = w?.opts?.find((x) => x.key === key);
  if (!f) return;
  wayVals(w)[key] = f.type === "switch" ? raw === true || raw === "true" : f.type === "number" ? Number(raw) || 0 : raw;
  previewWay(PS.pop.name, w);
  drawPop();
}
document.addEventListener("change", (ev) => { const el = ev.target.closest?.("#plpop [data-ploptin]"); if (el && PS.pick) setOpt(el.dataset.ploptin, el.value); });
document.addEventListener("keydown", (ev) => {
  if (ev.key === "Enter" && ev.target.matches?.("#plpop [data-plcode]")) { ev.preventDefault(); document.querySelector("#plpop [data-plsharego]")?.click(); return; }
  if (ev.key === "Escape" && PS.pick?.portMenu) { PS.pick.portMenu = false; drawPop(); return; }
  if (ev.key === "Escape" && PS.pop) closePop();
});
addEventListener("resize", () => { if (PS.pop) { delete PS.pop.dy; drawPop(); } });
document.addEventListener("click", (ev) => {
  const t = (s) => ev.target.closest?.(s);
  let el;
  if ((el = t("[data-plmenushare]"))) {
    ev.stopPropagation();
    if (typeof closeMenu === "function") closeMenu();
    // A plugin way's id has a "|" of its own: the container's name is the last part.
    const parts = el.dataset.plmenushare.split("|"), name = parts.pop(), way = parts.join("|");
    return startShare(name, way, null, 0, false);
  }
  if ((el = t("[data-plpick]"))) {
    ev.stopPropagation(); ev.preventDefault();
    if (typeof closeMenu === "function") closeMenu();
    const name = el.dataset.plpick;
    if (PS.pop?.type === "pick" && PS.pop.name === name && !el.closest("#plpop")) return closePop();
    return openPicker(name, el);
  }
  if ((el = t("[data-pllive]"))) {
    ev.stopPropagation(); ev.preventDefault();
    const name = el.dataset.pllive;
    if (PS.pop?.type === "live" && PS.pop.name === name) return closePop();
    openPop("live", name, el);
    return drawPop();
  }
  if (t("#plpop")) {
    if ((el = t("[data-plway]"))) {
      PS.pick.way = el.dataset.plway;
      drawPop();
      // The way just chosen shows its options: bring them into view if the window is short.
      document.querySelector("#plpop .opt.on + *")?.scrollIntoView({ block: "nearest" });
      document.querySelector("#plpop .opt.on")?.scrollIntoView({ block: "nearest" });
      return;
    }
    if ((el = t("[data-plopt]"))) { ev.stopPropagation(); setOpt(el.dataset.plopt, el.dataset.plval); return; }

    if ((el = t("[data-plregen]"))) { if (typeof shGenPasscode === "function") PS.pick.code = shGenPasscode(); return drawPop(); }
    if ((el = t("[data-plportmenu]"))) { ev.stopPropagation(); PS.pick.portMenu = !PS.pick.portMenu; return drawPop(); }
    if ((el = t("[data-plportpick]"))) {
      PS.pick.port = Number(el.dataset.plportpick) || PS.pick.port; PS.pick.portMenu = false;
      for (const w of shareWays()) if (w.pid) previewWay(PS.pop.name, w);
      return drawPop();
    }
    if (PS.pick?.portMenu && !t(".pmenu")) { PS.pick.portMenu = false; drawPop(); }
    if ((el = t("[data-plalways]"))) { ev.preventDefault(); PS.pick.always = !PS.pick.always; return drawPop(); }
    if (t("[data-plclose]")) return closePop();
    if ((el = t("[data-plsharego]"))) {
      const p = PS.pick;
      if (!p?.way || el.disabled) return;
      // Already shared that way since the picker was last drawn: show that instead of starting again.
      if (pickShares(el.dataset.plsharego).some((x) => x.way === p.way)) return drawPop();
      if (p.always) { try { localStorage.setItem("kiri.share.default", p.way); } catch {} }
      let code = "";
      if (p.way === "kiri" && p.pw) {
        code = typeof shValidCode === "function" ? shValidCode(p.code) : p.code;
        if (!code) { document.querySelector("#plpop [data-plcode]")?.focus(); if (typeof toast === "function") toast("error", "Enter a passcode or user:password"); return; }
      }
      const w = wayById(p.way);
      return startShare(el.dataset.plsharego, p.way, w?.pid ? { ...wayVals(w) } : null, p.port, code, true);
    }
    if ((el = t("[data-plcodecopy]"))) el.dataset.plcopy = PS.pick?.code || "";
    if ((el = t("[data-plcopy]"))) { if (!el.dataset.plcopy) return; send("copy", { name: el.dataset.plcopy }); PS.copied = el.dataset.plcopy; drawPop(); setTimeout(() => { PS.copied = ""; if (PS.pop) drawPop(); }, 1400); return; }
    if ((el = t("[data-plopen]"))) { if (el.dataset.plowner) sendPlugin("open", el.dataset.plowner, { url: el.dataset.plopen }); return; }
    if ((el = t("[data-plshopen]"))) { send("shareopen", { id: el.dataset.plshopen }); return; }
    if ((el = t("[data-plstop]"))) {
      // way|name|id, and a plugin way's id has a "|" of its own: read name and id from the end.
      const parts = el.dataset.plstop.split("|"), id = parts.pop(), name = parts.pop(), way = parts.join("|");
      // The window stays open and the row says it is disconnecting until the share has ended.
      if (!PS.waitStop.some((x) => x.name === name && x.way === way)) PS.waitStop.push({ name, way });
      if (way === "kiri") { if (typeof shStop === "function") shStop(id); return drawPop(); }
      const w = wayById(way);
      if (w) {
        const c = ctrOf(name);
        PS.stopping[`${name}|${w.pid}`] = Date.now();
        for (const x of P.shareTunnels[name] || []) if (x.pluginId === w.pid) x.state = "stopping";
        runAction(w.pid, `stop:${name}`, c ? toTargetPayload("container", c) : { kind: "container", name }, null);
        plPoll(true);
        render();
        drawPop();
      }
      return;
    }
    if (t("[data-shmodal]")) { closePop(); return; }
    // A way's "settings" button: the window closes, and the click goes on to open them.
    if (!t("[data-plgo]")) return;
    closePop();
  }
  if (PS.pop && !t(".shs .pick,[data-pllive]")) closePop();
  if ((el = t("[data-plshkiri]"))) {
    ev.stopPropagation();
    if (typeof closeMenu === "function") closeMenu();
    if (typeof shShare === "function") shShare(el.dataset.plshkiri);
    return;
  }
  if ((el = t("[data-plshplug]"))) {
    ev.stopPropagation();
    if (typeof closeMenu === "function") closeMenu();
    const [pid, sname, cnameArg] = el.dataset.plshplug.split("|");
    const p = P.byId[pid];
    if (p) {
      const label = p.places?.share?.[0]?.label || p.name;
      const arr = P.shareTunnels[cnameArg] || (P.shareTunnels[cnameArg] = []);
      if (!arr.some((x) => x.pluginId === pid)) arr.push({ pluginId: pid, label });
    }
    const ctr = ctrOf(cnameArg);
    return runAction(pid, `share:${sname}`, ctr ? toTargetPayload("container", ctr) : { kind: "container", name: cnameArg }, null);
  }
  if ((el = t("[data-plsegopt]"))) {
    ev.stopPropagation();
    const seg = el.closest("[data-plseg]");
    if (seg) {
      const val = el.dataset.plsegopt;
      const inp = seg.querySelector("input[data-plfield]");
      if (inp) inp.value = val;
      seg.querySelectorAll("[data-plsegopt]").forEach((b) => b.classList.toggle("on", b === el));
    }
    return;
  }
  if ((el = t("[data-placctcheck]"))) {
    ev.stopPropagation();
    checkAccount(P.byId[el.dataset.placctcheck], false);
    return render();
  }
  if ((el = t("[data-plshare]"))) {
    ev.stopPropagation();
    P.shareFilter = el.dataset.plshare;
    return render();
  }
  if ((el = t("[data-plfold]")) && !t("[data-plgo]")) {
    ev.stopPropagation();
    const id = el.dataset.plfold;
    P.folded.has(id) ? P.folded.delete(id) : P.folded.add(id);
    return renderSidebar();
  }
  if ((el = t("[data-plview]"))) {
    ev.stopPropagation(); ev.preventDefault();
    return openPluginPage(el.dataset.plview);
  }
  if ((el = t("[data-plnote]"))) {
    ev.stopPropagation();
    const p = P.byId[el.dataset.plnote];
    if (p) openNotePanel(el, [p]);
    return;
  }
  if ((el = t("[data-plnotemore]"))) {
    ev.stopPropagation();
    const all = enabled().filter((p) => p.places?.status && p.status && p.status.text && !P.hidden.has(p.id + ":note"));
    return openNotePanel(el, all.slice(2));
  }
  if ((el = t("[data-plchoice]"))) {
    ev.stopPropagation();
    const k = el.dataset.plchoice;
    const items = enabled().flatMap((p) => (p.places?.[k] || []).map((x) => [p, x]));
    return openSubMenu(el, items.map(([p, x]) => `<button class="plitem" role="menuitem" data-plchose="${plEsc(p.id)}|${plEsc(k)}|${plEsc(x.name)}">${plMark(p, 14)}${plEsc(x.label)}</button>`).join(""));
  }
  if ((el = t("[data-plsubof]"))) {
    ev.stopPropagation();
    const p = P.byId[el.dataset.plsubof], m = el.closest(".menu")?._pl;
    if (!p || !m) return;
    const acts = actsOf(p).filter((a) => a.on === m.kind && matchesWhen(a.when, m.kind, m.target));
    return openSubMenu(el, acts.map((a) => `<button class="plitem" role="menuitem" data-plact="${plEsc(p.id)}|${plEsc(a.id)}">${plEsc(a.label)}</button>`).join(""));
  }
  if ((el = t("[data-plact]"))) {
    ev.stopPropagation();
    const [pid, aid] = el.dataset.plact.split("|");
    const m = document.querySelector(".menu:not(.plsubmenu)")?._pl;
    if (typeof closeMenu === "function") closeMenu();
    document.querySelector(".plsubmenu")?.remove();
    return runAction(pid, aid, m ? toTargetPayload(m.kind, m.target) : null, null);
  }
  if ((el = t("[data-plchose]"))) {
    ev.stopPropagation();
    const [pid, k, name] = el.dataset.plchose.split("|");
    const m = document.querySelector(".menu:not(.plsubmenu)")?._pl;
    if (typeof closeMenu === "function") closeMenu();
    document.querySelector(".plsubmenu")?.remove();
    return runAction(pid, `${k}:${name}`, m ? toTargetPayload(m.kind, m.target) : null, null);
  }
  if ((el = t("[data-pltab]"))) {
    ev.stopPropagation(); ev.preventDefault();
    P.tab = el.dataset.pltab;
    return render();
  }
  if (t("[data-dtab],[data-cmptab],[data-imgtab]")) { P.tab = null; $("pl-tabbody")?.remove(); }
  if ((el = t("[data-plset]"))) {
    ev.stopPropagation();
    const target = el.dataset.plset;
    P.set = target;
    if (P.set === "__manager__") {
      P.mgrTab = "installed";
      if (!P.catalog.length) sendPlugin("catalog", "", {});
    }
    return render();
  }
  if ((el = t("[data-plmore]"))) {
    ev.stopPropagation();
    send("open", { name: el.dataset.plmore });
    return;
  }
  if ((el = t("[data-plzoom]"))) {
    ev.stopPropagation();
    openDialog(`<div class="pllightbox" role="dialog" aria-modal="true"><img src="${plEsc(el.dataset.plzoom)}" alt="Plugin preview"><div class="f"><button class="btn sm" data-plclose>Close</button></div></div>`);
    return;
  }
  if ((el = t("[data-plopen]")) && !t("button")) {
    ev.stopPropagation();
    return openPlugin(el.dataset.plopen);
  }
  if ((el = t("[data-plxopen]"))) {
    ev.stopPropagation();
    if (typeof closeMenu === "function") closeMenu();
    return openPlugin(el.dataset.plxopen, el.dataset.plxtabto || "");
  }
  if ((el = t("[data-plxtab]"))) {
    ev.stopPropagation();
    return openPlugin(P.set, el.dataset.plxtab);
  }
  if ((el = t("[data-plxall]"))) { ev.stopPropagation(); P.mgrAll = !P.mgrAll; return render(); }
  if ((el = t("[data-plxsec]"))) {
    ev.stopPropagation();
    const k = el.dataset.plxsec;
    if (P.catOpen.has(k)) P.catOpen.delete(k); else P.catOpen.add(k);
    return render();
  }
  if ((el = t("[data-plxmenu]"))) {
    ev.stopPropagation();
    if (typeof closeMenu === "function") closeMenu();
    const tick = (on) => (on ? "✓ " : "");
    showMenu0?.(el, el.dataset.plxmenu === "sort" ? [
      [`${tick(P.sort === "name")}Sort by name`, 'data-plxsort="name"'],
      [`${tick(P.sort === "used")}Sort by most used`, 'data-plxsort="used"'],
      [`${tick(P.only.verified)}Show signed plugins`, 'data-plxonly="verified"'],
      [`${tick(P.only.folders)}Show plugins from folders`, 'data-plxonly="folders"'],
    ] : [
      ["Activity of all plugins", 'data-plxact="activity"'],
      ["Check for updates", 'data-plxact="updates"'],
    ]);
    return;
  }
  if ((el = t("[data-plxsort]"))) { ev.stopPropagation(); if (typeof closeMenu === "function") closeMenu(); P.sort = el.dataset.plxsort; if (P.sort === "used" && !P.actLocal) sendPlugin("activity", "", { limit: 1 }); return render(); }
  if ((el = t("[data-plxonly]"))) { ev.stopPropagation(); if (typeof closeMenu === "function") closeMenu(); const k = el.dataset.plxonly; P.only[k] = !P.only[k]; return render(); }
  if ((el = t("[data-plxact]"))) {
    ev.stopPropagation();
    if (typeof closeMenu === "function") closeMenu();
    const a = el.dataset.plxact;
    if (a === "updates") { sendPlugin("catalog", "", {}); return; }
    P.mgrTab = a === "activity" ? "activity" : "installed";
    P.actf = "all";
    P.actPage = 1;
    if (a === "activity") fetchActivityPage("", "all", 1);
    return render();
  }
  if ((el = t("[data-plxaf]"))) {
    ev.stopPropagation();
    P.actf = el.dataset.plxaf;
    P.actPage = 1;
    if (!P.actLocal) fetchActivityPage(activityPid(), P.actf, 1);
    return render();
  }
  if ((el = t("[data-plxpage]"))) {
    ev.stopPropagation();
    if (!el.disabled) turnActivityPage(+el.dataset.plxpage);
    return;
  }
  if ((el = t("[data-pllogmore]"))) {
    ev.stopPropagation();
    const k = el.dataset.pllogmore;
    P.logLimit[k] = (P.logLimit[k] || 50) + 50;
    return render();
  }
  if ((el = t("[data-plxcopy]"))) {
    ev.stopPropagation();
    const all = actLines(el.dataset.plxcopy).map((l) => `${new Date(l.at).toTimeString().slice(0, 8)}  ${l.ok ? "OK " : "ERR"}  ${l.id}  ${l.kind} (${l.ms}ms)  ${l.text}`);
    if (!all.length) return;
    // The app copies 4,096 bytes at most: copy the lines that fit, and say how many.
    const enc = new TextEncoder(), lines = [];
    let bytes = 0;
    for (const l of all) { const n = enc.encode(l).length + 1; if (bytes + n > 4096) break; bytes += n; lines.push(l); }
    if (!lines.length) lines.push(all[0].slice(0, 1000));
    send("copy", { name: lines.join("\n") });
    P.actCopied = lines.length < all.length ? `Copied ${lines.length} of ${all.length}` : "Copied";
    setTimeout(() => { P.actCopied = false; if (P.set) render(); }, 1500);
    return render();
  }
  if ((el = t("form[data-plsettings] [data-plxset]"))) {
    ev.stopPropagation();
    const k = el.dataset.plxset, f = fieldOf(P.byId[P.set], k);
    if (f && JSON.stringify(f.value) === JSON.stringify(el.dataset.v)) delete draftOf(P.set)[k]; else draftOf(P.set)[k] = el.dataset.v;
    return saveSettings(P.set, [k]);
  }
  if ((el = t("form[data-plsettings] [data-plxsw]"))) {
    ev.stopPropagation();
    const k = el.dataset.plxsw, f = fieldOf(P.byId[P.set], k), v = el.getAttribute("aria-checked") !== "true";
    if (f && !!f.value === v) delete draftOf(P.set)[k]; else draftOf(P.set)[k] = v;
    return saveSettings(P.set, [k]);
  }
  if ((el = t("form[data-plsettings] [data-plxplace]"))) {
    ev.stopPropagation();
    return setPlace(P.set, el.dataset.plxplace, el.getAttribute("aria-checked") !== "true");
  }
  if ((el = t("[data-plxedit]"))) {
    ev.stopPropagation();
    const k = el.dataset.plxedit;
    P.editing.add(`${P.set}|${k}`);
    render();
    const inp = document.querySelector(`form[data-plsettings] [data-plfield="${CSS.escape(k)}"]`);
    inp?.focus(); inp?.select?.();
    return;
  }
  if ((el = t("[data-plxeditx]"))) {
    ev.stopPropagation();
    const k = el.dataset.plxeditx;
    P.editing.delete(`${P.set}|${k}`);
    delete draftOf(P.set)[k];
    if (P.setErrors[P.set]) delete P.setErrors[P.set][k];
    return render();
  }
  if ((el = t("[data-plxreplace]"))) {
    ev.stopPropagation();
    const k = el.dataset.plxreplace;
    if (P.replacing) {
      // Leaving a Replace (Cancel, or opening another): what was typed goes, and its refusal with it.
      const old = P.replacing.slice(P.replacing.indexOf("|") + 1);
      delete draftOf(P.set)[old];
      if (P.setErrors[P.set]) delete P.setErrors[P.set][old];
    }
    P.replacing = k ? `${P.set}|${k}` : "";
    render();
    if (k) document.querySelector(`form[data-plsettings] [data-plfield="${CSS.escape(k)}"]`)?.focus();
    return;
  }
  if ((el = t("[data-plxsave]"))) { ev.stopPropagation(); return saveSettings(el.dataset.plxsave); }
  if (t("[data-stab]")) { P.set = null; dropSecretsExcept(""); }
  if ((el = t("[data-plfilter]"))) {
    ev.stopPropagation();
    P.filter = el.dataset.plfilter;
    if (!P.catalog.length) sendPlugin("catalog", "", {});
    return render();
  }
  if ((el = t("[data-plcatprompt]"))) {
    ev.stopPropagation();
    if (typeof closeMenu === "function") closeMenu();
    const p = P.catalog.find((x) => x.id === el.dataset.plcatprompt);
    if (!p) return;
    if (p.path) {
      showInstallPrompt(p, p.path, "");
    } else if (p.source === "directory" && p.id) {
      const req = ++P.promptReq;
      showInstallLoading(p, req);
      sendPlugin("prompt", p.id, { id: p.id, req: String(req) });
    } else {
      showInstallPrompt(p, "", "");
    }
    return;
  }
  if ((el = t("[data-pladdmenu]"))) {
    ev.stopPropagation();
    if (typeof closeMenu === "function") closeMenu();
    showMenu0?.(el, [
      ["Install from folder…", "data-plpickdir"],
      ["Create a plugin…", "data-plcreatehelp"],
      ["Developer docs ↗", 'data-plmore="https://developer.runkiri.com/plugins/"'],
    ]);
    return;
  }
  if ((el = t("[data-plcreatehelp]"))) {
    ev.stopPropagation();
    if (typeof closeMenu === "function") closeMenu();
    openDialog(`<div class="plmodal" role="dialog" aria-modal="true">
      <div class="mh">${plMark({ name: "Kiri", mark: { icon: "plug", colour: "#2563EB" } }, 24)}<div><h3>Create a Kiri plugin</h3><small>WebAssembly or container sandbox</small></div><button type="button" class="btn sm x" data-plclose aria-label="Close">✕</button></div>
      <div class="plbody" style="padding-bottom:0">
        <p class="pltext" style="margin:0">Scaffold a ready-to-build Rust WebAssembly plugin with one command:</p>
        <div class="pllog"><div>kiri plugin new my-plugin</div><div>cd my-plugin &amp;&amp; cargo build --target wasm32-unknown-unknown --release</div><div>cp target/wasm32-unknown-unknown/release/*.wasm plugin.wasm</div><div>kiri plugin install .</div></div>
        <div class="plbtns"><button type="button" class="btn sm primary" data-plpickdir data-plclose>Install from folder…</button><button type="button" class="btn sm" data-plclose>Close</button></div>
      </div>
    </div>`);
    return;
  }
  // Its own name: "data-plpick" is the share picker's, whose handler comes first.
  if ((el = t("[data-plpickdir]"))) {
    ev.stopPropagation();
    // The click stops here, so what it was in (the Add menu or the dialog) is closed by hand.
    if (typeof closeMenu === "function") closeMenu();
    $("pldlg")?.remove();
    return sendPlugin("pick", "", {});
  }
  if ((el = t("[data-plinstall]"))) {
    ev.stopPropagation();
    if (!el.dataset.plsha) return showNotice("kiri", "Missing plugin digest - reopen install prompt", "bad");
    const path = el.dataset.plinstall || "";
    const pid = el.dataset.plid || "";
    const body = path ? { path, sha256: el.dataset.plsha } : { id: pid, sha256: el.dataset.plsha };
    return sendPlugin("install", pid, body);
  }
  if ((el = t("[data-pltoggle]"))) {
    ev.stopPropagation();
    if (typeof closeMenu === "function") closeMenu();
    const id = el.dataset.pltoggle, next = el.getAttribute("aria-checked") !== "true";
    return sendPlugin(next ? "on" : "off", id, {});
  }
  if ((el = t("[data-plswitch]"))) {
    el.setAttribute("aria-checked", el.getAttribute("aria-checked") === "true" ? "false" : "true");
    return;
  }
  if ((el = t("[data-plrefresh]"))) {
    ev.stopPropagation();
    invalidateCache(el.dataset.plrefresh);
    return render();
  }
  if ((el = t("[data-plgo]")) && el.dataset.plgo) {
    ev.stopPropagation(); ev.preventDefault();
    const go = el.dataset.plgo, owner = el.dataset.plowner || "", ask = el.dataset.plask;
    if (ask && !window.confirm(ask)) return;
    return navigate(go, owner);
  }
  if ((el = t("[data-plrowmenu]"))) {
    ev.stopPropagation();
    if (typeof closeMenu === "function") closeMenu();
    const pid = el.dataset.plrowmenu;
    let items = [];
    try { items = JSON.parse(el.dataset.plmenujson || "[]"); } catch {}
    showMenu0?.(el, items.map((x) => [plEsc(x.label), `data-plgo="${plEsc(x.go || "")}" data-plask="${plEsc(x.ask || "")}" data-plowner="${plEsc(pid)}"`]));
    return;
  }
  if ((el = t("[data-plmgrmenu]"))) {
    ev.stopPropagation();
    if (typeof closeMenu === "function") closeMenu();
    const id = el.dataset.plmgrmenu, p = P.byId[id];
    if (!p) return;
    const upd = P.catalog.some((x) => x.id === id && (x.path || x.source === "directory")) ? updateFor(p) : "";
    showMenu0?.(el, [
      ["Settings", `data-plxopen="${plEsc(id)}" data-plxtabto="settings"`],
      ["Activity", `data-plxopen="${plEsc(id)}" data-plxtabto="activity"`],
      ["Permissions", `data-plxopen="${plEsc(id)}" data-plxtabto="permissions"`],
      ...(upd ? [[`Update to ${plEsc(upd)}`, `data-plcatprompt="${plEsc(id)}"`]] : []),
      [p.on ? "Switch off" : "Switch on", `data-pltoggle="${plEsc(id)}" aria-checked="${p.on ? "true" : "false"}"`],
      ["Remove", `data-plrm="${plEsc(id)}"`, "danger"],
    ]);
    return;
  }
  if ((el = t("[data-plrm]"))) {
    ev.stopPropagation();
    if (typeof closeMenu === "function") closeMenu();
    const id = el.dataset.plrm;
    sendPlugin("remove", id, {});
    return;
  }
  if ((el = t("[data-plhide]"))) {
    P.hidden.add(el.dataset.plhide);
    saveHidden();
    if (typeof closeMenu === "function") closeMenu();
    return render();
  }
  if (P.panel && !t(".plpanel")) closePanel();
  if (!t(".plsubmenu") && !t("[data-plchoice],[data-plsubof]")) document.querySelector(".plsubmenu")?.remove();
}, true);

// Typing in a plugin's settings goes into the draft; the page is redrawn from it.
function draftInput(ev) {
  const el = ev.target.closest?.("form[data-plsettings] [data-plfield]");
  if (!el || !P.byId[P.set]) return false;
  const k = el.dataset.plfield;
  const d = draftOf(P.set), f = fieldOf(P.byId[P.set], k);
  d[k] = el.value;
  // Back to the saved value: nothing is drafted (a field opened with Edit stays open until Cancel or Save).
  if (f && f.type !== "secret" && JSON.stringify(f.type === "number" ? numOf(el.value) : el.value) === JSON.stringify(f.value)) delete d[k];
  return true;
}
document.addEventListener("change", (ev) => {
  const size = ev.target.closest?.(".settings-body [data-plxsize]");
  if (size) {
    P.actSize = ACT_SIZES.includes(+size.value) ? +size.value : ACT_SIZES[0];
    return turnActivityPage(1);
  }
  if (draftInput(ev)) {
    // A dropdown saves as it changes; typed text waits for its Save.
    const el = ev.target.closest("[data-plfield]");
    if (el.tagName === "SELECT") return saveSettings(P.set, [el.dataset.plfield]);
    render();
  }
}, true);
document.addEventListener("input", (ev) => {
  if (draftInput(ev)) return render(); // the field, its caret and the scroll position are kept
  const inp = ev.target.closest?.("[data-plsearch]");
  if (!inp) return;
  P.search = inp.value;
  const pos = inp.selectionStart;
  render();
  const next = document.querySelector("[data-plsearch]");
  if (next) { next.focus(); try { next.setSelectionRange(pos, pos); } catch {} }
}, true);

document.addEventListener("submit", (ev) => {
  const form = ev.target.closest?.("form[data-plform], form[data-plsettings]");
  if (!form) return;
  ev.preventDefault();
  if (form.dataset.plsettings) {
    saveSettings(form.dataset.plsettings);
    return;
  }
  if (form.dataset.plform) {
    runAction(form.dataset.plowner, form.dataset.plform, null, readFormValues(form));
  }
}, true);

document.addEventListener("contextmenu", (ev) => {
  const t = (s) => ev.target.closest?.(s);
  let el;
  if ((el = t("[data-plnote]"))) {
    ev.preventDefault(); ev.stopPropagation();
    const id = el.dataset.plnote;
    showMenu0?.(el, [["Hide note", `data-plhide="${plEsc(id)}:note"`], ["Plugin settings", `data-plgo="settings" data-plowner="${plEsc(id)}"`]]);
    return;
  }
  if ((el = t("th.plcol"))) {
    ev.preventDefault(); ev.stopPropagation();
    const id = el.dataset.plcolp, v = el.closest("table")?.dataset.view || "";
    showMenu0?.(el, [["Hide column", `data-plhide="${plEsc(id)}:col:${plEsc(v)}"`]]);
    return;
  }
  if ((el = t("#content tr.row[data-key], #content tbody tr[data-key]"))) {
    const more = el.querySelector("[data-more]");
    if (more && typeof openMenu === "function") {
      ev.preventDefault(); ev.stopPropagation();
      openMenu(more, more.dataset.more);
      const m = document.querySelector(".menu");
      if (m) {
        m.style.left = `${Math.min(ev.clientX, innerWidth - m.offsetWidth - 8)}px`;
        m.style.top = `${Math.min(ev.clientY, innerHeight - m.offsetHeight - 8)}px`;
      }
      return;
    }
    const tblView = el.closest("table[data-view]")?.dataset.view || ui.view;
    const kindMap = { containers: "container", images: "image", volumes: "volume", networks: "network", builds: "build", pods: "pod", services: "service", compose: "compose-project" };
    const rkind = kindMap[tblView];
    if (rkind) {
      const target = { kind: rkind, id: el.dataset.key, name: el.dataset.key };
      const acts = enabled().flatMap((p) => actsOf(p).filter((a) => a.on === rkind && matchesWhen(a.when, rkind, target)).map((a) => [p, a]));
      if (acts.length) {
        ev.preventDefault(); ev.stopPropagation();
        const items = acts.map(([p, a]) => [`${plMark(p, 14)}${plEsc(a.label)}`, `data-plact="${plEsc(p.id)}|${plEsc(a.id)}"`]);
        showMenu0?.(el, items);
        const m = document.querySelector(".menu");
        if (m) {
          m._pl = { kind: rkind, target };
          m.style.left = `${Math.min(ev.clientX, innerWidth - m.offsetWidth - 8)}px`;
          m.style.top = `${Math.min(ev.clientY, innerHeight - m.offsetHeight - 8)}px`;
        }
      }
    }
  }
}, true);

/* ---------- Incoming host events (api/plugins.md §5) ---------- */
function syncShareTunnels() {
  const next = {};
  for (const p of enabled()) {
    const sh = p.shares;
    if (!sh || typeof sh !== "object") continue;
    for (const [target, info] of Object.entries(sh)) {
      const arr = next[target] || (next[target] = []);
      arr.push({
        pluginId: p.id,
        label: info?.label || p.places?.share?.[0]?.label || p.name,
        url: info?.url || "",
        state: info?.state || (info?.url ? "live" : "starting"),
        hostPort: info?.host_port || 0,
      });
    }
  }
  for (const [target, arr] of Object.entries(P.shareTunnels || {})) for (const t of arr) {
    if (t.at && Date.now() - t.at < 60000 && !PS.stopping[`${target}|${t.pluginId}`] && !(next[target] || []).some((x) => x.pluginId === t.pluginId)) (next[target] || (next[target] = [])).push(t);
  }
  // A share stopped here says so until the plugin no longer lists it (or for two minutes).
  for (const k of Object.keys(PS.stopping)) {
    const i = k.lastIndexOf("|"), t = (next[k.slice(0, i)] || []).find((x) => x.pluginId === k.slice(i + 1));
    if (t && Date.now() - PS.stopping[k] <= PL_FAST_MS) t.state = "stopping"; else delete PS.stopping[k];
  }
  P.shareTunnels = next;
}

function onEvent(e) {
  switch (e.type) {
    case "plugins":
      P.list = Array.isArray(e.plugins) ? e.plugins : [];
      P.byId = Object.fromEntries(P.list.map((p) => [p.id, p]));
      recheckSaved();
      if (typeof splitPluginCtrs === "function") splitPluginCtrs();
      syncShareTunnels();
      plPoll();
      checkStopped();
      if (PS.pop) drawPop();
      renderStatusNotes();
      renderSidebar();
      if (P.page || ui.view === "settings" || P.list.length) render();
      break;
    case "plugin-result": {
      const p = P.pending.get(e.req);
      if (p) {
        P.pending.delete(e.req);
        if (e.ok) p.resolve(e.result);
        else p.reject(new Error(e.error || "Plugin job failed"));
      }
      break;
    }
    case "plugin-notice":
      if (!pluginsOn()) break;
      if (P.byId[e.id] && !placeOn(P.byId[e.id], "notices")) break;
      showNotice(e.id, e.text, e.tone, e.button);
      break;
    case "plugin-refresh":
      invalidateCache(e.place === "all" ? "" : `${e.place}:${e.id}:`);
      render();
      break;
    case "plugin-prompt":
      if (!pluginsOn()) break;
      if (e.req && String(e.req) !== String(P.promptReq)) break;
      if (e.error) {
        if ($("pldlg")?.querySelector("[data-plloading]")) $("pldlg").remove();
        showNotice("kiri", e.error, "bad");
      } else if (e.plugin) {
        showInstallPrompt(e.plugin, e.path || "", e.id || "");
      }
      break;
    case "plugin-activity": {
      if (e.counts && typeof e.counts === "object") P.actCounts = e.counts;
      const lines = Array.isArray(e.lines) ? e.lines : [];
      if (e.total == null) {
        // Every line at once, with no total: the window pages and filters them itself.
        P.actLocal = true;
        P.actShown = null;
        P.activity = lines;
      } else if (e.seq === P.actSeq && P.actWant) {
        const w = P.actWant, total = Number(e.total);
        // The page emptied (lines aged out, or fewer match now): step back to the last page.
        if (!lines.length && total > 0 && w.page > 1) { fetchActivityPage(w.pid, w.f, Math.ceil(total / w.size)); break; }
        P.actLocal = false;
        P.activity = lines;
        P.actShown = { scope: w.scope, offset: Number(e.offset || 0), size: w.size, total };
      }
      // Else: a reply to a request since replaced, or one sent for the counts alone.
      if (ui.view === "settings" && P.set) render();
      break;
    }
    case "plugin-catalog":
      P.catalog = Array.isArray(e.plugins) ? e.plugins : [];
      if (ui.view === "settings" && P.set) render();
      break;
    case "plugin-settings-error":
      if (!e.id) break;
      const sent = P.saving[e.id]?.vals || {}, p = P.byId[e.id], d = P.draft[e.id] || {};
      delete P.saving[e.id];
      const errs = (P.setErrors[e.id] = e.errors && typeof e.errors === "object" ? { ...e.errors } : {});
      // A switch or a choice that wasn't saved goes back to what is saved; typed text stays to be fixed.
      const back = [];
      // (Kept when the plugin points at another setting that is on screen to be fixed.)
      const isPick = (k) => { const f = p && fieldOf(p, k); return !!f && (f.type === "switch" || f.type === "choice"); };
      const elsewhere = Object.keys(errs).some((k) => !isPick(k) && p && fieldOf(p, k) && settingVisible(fieldOf(p, k), valsOf(p)));
      for (const k of Object.keys(sent)) if (isPick(k) && (errs[k] || !elsewhere)) { delete d[k]; back.push(k); }
      const said = back.map((k) => errs[k]).find((x) => typeof x === "string") || Object.values(errs).find((x) => typeof x === "string");
      for (const k of back) delete errs[k];
      plToast("error", said ? `Not saved: ${said}` : `${p?.name || "The plugin"} didn't save that. Try again.`);
      saveQueued(e.id);
      render();
      break;
    case "plugin-settings-saved": {
      if (!e.id) break;
      // What was sent is saved; anything typed since stays a draft.
      const sent = P.saving[e.id]?.vals || {}, d = P.draft[e.id] || {};
      for (const k of Object.keys(sent)) if (JSON.stringify(d[k]) === JSON.stringify(sent[k]) || (typeof sent[k] === "number" && numOf(d[k]) === sent[k])) delete d[k];
      delete P.saving[e.id];
      P.setErrors[e.id] = {};
      if (P.replacing.startsWith(`${e.id}|`) && P.replacing.slice(e.id.length + 1) in sent) P.replacing = "";
      dropEditing(e.id);
      delete P.acct[e.id];
      P.recheck[e.id] = true;
      recheckSaved();
      plToast("ok", "Saved");
      saveQueued(e.id);
      render();
      break;
    }
  }
}

function syncEnabled() {
  if (!pluginsOn()) {
    P.page = null;
    P.set = null;
    P.tab = null;
    closePanel();
    dropSecretsExcept("");
  } else if (!P.catalog.length) {
    sendPlugin("catalog", "", {});
  }
  renderStatusNotes();
  renderSidebar();
}

window.KIRI_PLUGINS = { onEvent, showChecks, showInstallPrompt, syncEnabled, state: P };
})();
