// Runs static/page.js against a stub DOM built from the enrolment screen
// the server rendered (#4929 R-P1), and asserts what the owner is shown.
// An id page.js reads that the screen lacks is null here, as in a browser.
//
//   node pagejs.js page.js factory.html reset.html enrolled.html home.html own.html
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

const [script, factoryHTML, resetHTML, enrolledHTML, homeHTML, ownHTML] = process.argv.slice(2).map(p => fs.readFileSync(p, "utf8"));

// dom is a flat stub of html's elements: each tag with an id, a form's
// button and named inputs, its hidden attribute, and the page actions'
// buttons (class "act") by their data-action.
function dom(html) {
  const byId = {}, forms = [], acts = [], divs = [];
  let form = null;
  for (const m of html.matchAll(/<(\/?)(\w+)([^>]*)>/g)) {
    const [, close, tag, attrs] = m;
    if (close) { if (tag === "form") form = null; if (tag === "div") divs.pop(); continue; }
    const attr = n => { const a = attrs.match(new RegExp("\\b" + n + "=\"([^\"]*)\"")); return a && a[1]; };
    const el = {
      tag, id: attr("id"), hidden: /\shidden\b/.test(attrs), textContent: "", disabled: false, value: "",
      dataset: {}, elements: {}, listeners: {}, children: [], namespaceURI: "svg",
      addEventListener(t, f) { this.listeners[t] = f; },
      setAttribute() {}, appendChild(c) { this.children.push(c); },
      querySelector(s) { return s === "button" ? this.button : null; },
      parentElement: divs[divs.length - 1] || null,
      replaceChildren(...c) { this.children = c; }, prepend(c) { this.children.unshift(c); },
    };
    if (tag === "div") divs.push(el);
    // A paragraph with an id keeps the text the server drew in it.
    if (tag === "p" && el.id) el.textContent = html.slice(m.index + m[0].length).split("<")[0];
    for (const d of ["rp", "action", "target", "confirm"]) {
      const v = attr("data-" + d);
      if (v !== null) el.dataset[d] = v;
    }
    if (tag === "button" && attr("class") === "act") acts.push(el);
    if (el.id) byId[el.id] = el;
    if (tag === "form") { forms.push(el); form = el; }
    if (form && tag === "button") form.button = el;
    if (form && tag === "input" && attr("name")) form.elements[attr("name")] = el;
  }
  return { byId, forms, acts };
}

// run loads page.js on html with fetch answering answers[path] as
// [status, body], or as a list of them taken in turn, and returns the stub
// elements; confirmed is the owner's answer to a confirm().
function run(html, answers, confirmed = true) {
  const { byId, forms, acts } = dom(html);
  const posted = [], bodies = [], timers = [];
  let ready = null;
  const cred = { rawId: new ArrayBuffer(1), response: {
    getPublicKeyAlgorithm: () => -7, getPublicKey: () => new ArrayBuffer(1),
    authenticatorData: new ArrayBuffer(1), clientDataJSON: new ArrayBuffer(1), signature: new ArrayBuffer(1) } };
  const ctx = {
    document: {
      getElementById: id => byId[id] || null,
      querySelectorAll: s => s === "form" ? forms : s === "button.act" ? acts : [],
      querySelector: () => ({ content: "token" }),
      addEventListener: (t, f) => { ready = f; },
      createElementNS: () => ({ tag: "rect", setAttribute() {} }),
      createElement: tag => ({ tag, className: "", textContent: "" }),
    },
    navigator: { credentials: { create: async () => cred, get: async () => cred } },
    crypto: { getRandomValues: a => a },
    atob: s => Buffer.from(s, "base64").toString("binary"),
    btoa: s => Buffer.from(s, "binary").toString("base64"),
    fetch: async (path, req) => {
      posted.push(path);
      bodies.push(JSON.parse(req.body));
      const a = answers[path];
      const [status, body] = Array.isArray(a[0]) ? a.shift() : a;
      // Status 0 is an answer lost with the network, as fetch rejects.
      if (status === 0) throw new TypeError("Failed to fetch");
      // Status -1 never answers (a dead socket) until the page aborts it.
      if (status === -1) return new Promise((_, reject) => {
        if (!req.signal) return;
        req.signal.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
      });
      return { ok: status === 200, status, statusText: "", json: async () => body };
    },
    confirm: () => confirmed,
    location: { reload() { ctx.reloaded = true; }, hash: "" },
    Uint8Array, ArrayBuffer, Error, String, JSON, AbortController,
    // Timers run only when a case fires them (fire), so none waits.
    setTimeout: (f, ms) => { timers.push({ f, ms }); return timers.length; }, clearTimeout: () => {},
  };
  vm.runInNewContext(script, ctx);
  ready();
  const fire = () => { for (const t of timers.splice(0)) t.f(); };
  return { el: byId, ctx, acts, posted, bodies, timers, fire };
}

const begin = [200, { id: "t", challenge: "AA", rp_id: "enforcer.home.arpa" }];
const card = replaced => ({ ssid: "Home", password: "ABCD EFGH", setup_replaced: replaced, qr: { size: 1, modules: "1" } });
const submit = (el, id) => el[id].listeners.submit({ preventDefault() {} });
const shownOnly = (el, ids) => {
  for (const id of ["net-join", "net-new", "net-kept", "rejoin", "finish"]) assert.equal(el[id].hidden, !ids.includes(id), id);
};

// The Status line each screen states as the server drew it (#6821 step
// back); the script must redraw it with these same words.
const statusOf = html => dom(html).byId.state.textContent;
const NONE = statusOf(factoryHTML), ENROLLED = statusOf(enrolledHTML), UNKNOWN = "Status: not known on this page.";
// The screen's own "page closed" fallback, which every refusal repeats.
const REOPEN = "Open this page again, " + dom(factoryHTML).byId["finish-text"].textContent.split("If this page closed, open it again, ")[1];

const cases = {
  // Each screen states its status, and the fallback keys the next step
  // to that line alone, each condition true on one kind of screen only.
  async statusStated() {
    assert.equal(NONE, "Status: no passkey is enrolled.");
    assert.equal(statusOf(resetHTML), NONE);
    assert.equal(ENROLLED, "Status: your passkey is enrolled.");
    assert.match(REOPEN, /read its Status line\. If it says your passkey is enrolled, open the home page and tap Make a new recovery code with your passkey\. If it says no passkey is enrolled, enrol with the code inside the case\.$/);
    for (const s of [NONE, ENROLLED, UNKNOWN]) assert.equal([/your passkey is enrolled/, /no passkey is enrolled/].filter(r => r.test(s)).length, s === UNKNOWN ? 0 : 1, s);
  },
  // The first enrolment (#6338): the join step shows the card while the
  // setup Wi-Fi is up, the last four unlock the switch, whose answer is
  // lost with the setup Wi-Fi, and the same tap sent from the Owner Wi-Fi
  // enrols and shows the recovery code.
  async first() {
    const { el, posted, bodies } = run(factoryHTML, { "/enrol/begin": begin,
      "/enrol/finish": [[200, { join: true, id: "t", network: card(true) }], [200, { recovery: "ABCD-EFGH", network: card(true) }]],
      "/enrol/handover": [0, null] });
    assert.equal(el.state.textContent, NONE);
    await submit(el, "enrol");
    assert.equal(el.result.textContent, "");
    assert.equal(el.state.textContent, NONE);
    assert.equal(el.enrol.hidden, true);
    assert.equal(el.shown.hidden, false);
    assert.equal(el["recovery-box"].hidden, true);
    assert.equal(el.network.hidden, false);
    shownOnly(el, ["net-join", "rejoin"]);
    assert.equal(el.ssid.textContent, "Home");
    assert.equal(el.password.textContent, "ABCD EFGH");
    assert.equal(el.qr.children.length, 1);
    el.last4.listeners.input({ target: { value: "xxxx" } });
    assert.equal(el.joined.hidden, true);
    el.last4.listeners.input({ target: { value: "e fgh" } });
    assert.equal(el.joined.hidden, false);
    await el.handover.listeners.click();
    assert.deepEqual(bodies[2], { id: "t" });
    assert.equal(el.result.textContent, "");
    shownOnly(el, ["net-join", "finish"]);
    await el["finish-enrol"].listeners.click();
    assert.deepEqual(posted, ["/enrol/begin", "/enrol/finish", "/enrol/handover", "/enrol/finish"]);
    assert.deepEqual(bodies[3], bodies[1]);
    assert.equal(el.result.textContent, "");
    assert.equal(el["recovery-box"].hidden, false);
    assert.equal(el.recovery.textContent, "ABCD-EFGH");
    assert.equal(el.state.textContent, ENROLLED);
    shownOnly(el, ["net-new"]);
    assert.equal(el.qr.children.length, 1);
  },
  // The switch refused (the push failed and was undone): it is offered
  // again. Finish before the phone is on the Owner Wi-Fi: try again. A
  // switch whose answer was lost but undone: the join step again.
  async firstSwitchFailed() {
    const { el } = run(factoryHTML, { "/enrol/begin": begin,
      "/enrol/finish": [[200, { join: true, id: "t", network: card(true) }], [0, null], [200, { join: true, id: "t", network: card(true) }]],
      "/enrol/handover": [[500, { error: "Access point unreachable" }], [0, null]] });
    await submit(el, "enrol");
    await el.handover.listeners.click();
    assert.equal(el.result.textContent, "Not switched: Access point unreachable. The setup Wi-Fi is still on; try again in a minute.");
    assert.equal(el.handover.disabled, false);
    shownOnly(el, ["net-join", "rejoin"]);
    await el.handover.listeners.click();
    shownOnly(el, ["net-join", "finish"]);
    await el["finish-enrol"].listeners.click();
    assert.equal(el.result.textContent, "This page cannot be reached yet. Join the Owner Wi-Fi shown above, then tap Finish enrolling again.");
    // The lost answer may have enrolled: the line claims neither.
    assert.equal(el.state.textContent, UNKNOWN);
    assert.equal(el["finish-enrol"].disabled, false);
    await el["finish-enrol"].listeners.click();
    assert.match(el.result.textContent, /^The switch did not finish/);
    assert.equal(el.state.textContent, NONE);
    shownOnly(el, ["net-join", "rejoin"]);
    assert.equal(el.joined.hidden, true);
    assert.equal(el.handover.disabled, false);
  },
  // The enrolment refused after the switch: open the page again.
  async firstRefusedAfterSwitch() {
    const { el } = run(factoryHTML, { "/enrol/begin": begin,
      "/enrol/finish": [[200, { join: true, id: "t", network: card(true) }], [500, { error: "Disk full" }]],
      "/enrol/handover": [200, { done: true }] });
    await submit(el, "enrol");
    await el.handover.listeners.click();
    await el["finish-enrol"].listeners.click();
    assert.equal(el.result.textContent, "Finish enrolling was refused: Disk full. " + REOPEN);
    assert.equal(el.state.textContent, UNKNOWN);
    assert.equal(el["recovery-box"].hidden, true);
  },
  // Finish sent while the switch still pushes (#6821 L3 point 1): the
  // enforcer refuses it as switching, so the owner joins and taps again;
  // nothing says "Not enrolled" or "start again". A second switch tap
  // refused as switching still leads on to Finish.
  async firstFinishWhileSwitching() {
    const switching = [409, { error: "The switch to the Owner Wi-Fi is still running; join the Owner Wi-Fi, then finish enrolling", switching: true }];
    const { el } = run(factoryHTML, { "/enrol/begin": begin,
      "/enrol/finish": [[200, { join: true, id: "t", network: card(true) }], switching, [200, { recovery: "ABCD-EFGH", network: card(true) }]],
      "/enrol/handover": switching });
    await submit(el, "enrol");
    el.last4.listeners.input({ target: { value: "efgh" } });
    await el.handover.listeners.click();
    assert.equal(el.result.textContent, "");
    shownOnly(el, ["net-join", "finish"]);
    await el["finish-enrol"].listeners.click();
    assert.equal(el.result.textContent, "The switch to your Owner Wi-Fi is still running. Join the Owner Wi-Fi shown above, then tap Finish enrolling again.");
    assert.equal(el.state.textContent, NONE);
    assert.equal(el["recovery-box"].hidden, true);
    assert.equal(el["finish-enrol"].disabled, false);
    await el["finish-enrol"].listeners.click();
    assert.equal(el.recovery.textContent, "ABCD-EFGH");
    shownOnly(el, ["net-new"]);
  },
  // The enrolling answer lost, then the same tap again (#6821 L3 point 2):
  // the enforcer says the passkey is in force, so the page says enrolled
  // and points to a new recovery code, never "Not enrolled".
  async firstEnrolledAnswerLost() {
    const { el } = run(factoryHTML, { "/enrol/begin": begin,
      "/enrol/finish": [[200, { join: true, id: "t", network: card(true) }], [0, null], [200, { enrolled: true }]],
      "/enrol/handover": [0, null] });
    await submit(el, "enrol");
    await el.handover.listeners.click();
    await el["finish-enrol"].listeners.click();
    assert.match(el.result.textContent, /^This page cannot be reached yet/);
    assert.equal(el.state.textContent, UNKNOWN);
    await el["finish-enrol"].listeners.click();
    assert.equal(el.state.textContent, ENROLLED);
    assert.equal(el.result.textContent, "Enrolled: your passkey is in force, but its recovery code did not reach this phone. On the Owner Wi-Fi, open the home page, tap Make a new recovery code with your passkey and write the new code down.");
    assert.doesNotMatch(el.result.textContent, /Not enrolled/);
    assert.equal(el["recovery-box"].hidden, true);
    // Nothing on screen still says nothing is enrolled (#6821 UX point 1).
    shownOnly(el, ["net-new"]);
  },
  // The kept tap expired before the switch (#6821 UX point 2): the page
  // says to start again with the case code and offers no switch that
  // cannot work.
  async firstHandoverExpired() {
    const { el } = run(factoryHTML, { "/enrol/begin": begin,
      "/enrol/finish": [200, { join: true, id: "t", network: card(true) }],
      "/enrol/handover": [410, { error: "This enrolment expired or was already used; start again" }] });
    await submit(el, "enrol");
    el.last4.listeners.input({ target: { value: "efgh" } });
    await el.handover.listeners.click();
    assert.equal(el.result.textContent, "Not switched: this enrolment has ended. " + REOPEN + " Enrolling again shows the same Owner Wi-Fi.");
    assert.equal(el.state.textContent, UNKNOWN);
    assert.equal(el.handover.disabled, true);
    shownOnly(el, ["net-join"]);
  },
  // A hand-over whose answer never comes (a dead socket, #6821 UX
  // release note): after its timeout the page moves on to Finish.
  async firstHandoverHangs() {
    const { el, timers, fire } = run(factoryHTML, { "/enrol/begin": begin,
      "/enrol/finish": [200, { join: true, id: "t", network: card(true) }],
      "/enrol/handover": [-1, null] });
    await submit(el, "enrol");
    const click = el.handover.listeners.click();
    await new Promise(r => setImmediate(r));
    assert.deepEqual(timers.map(t => t.ms), [60000]);
    shownOnly(el, ["net-join", "rejoin"]);
    fire();
    await click;
    assert.equal(el.result.textContent, "");
    shownOnly(el, ["net-join", "finish"]);
  },
  // A failure with no card (a retry from the Owner network, #4929 R-UX4):
  // the form stays, ready for another try.
  async failed() {
    const { el } = run(factoryHTML, { "/enrol/begin": begin, "/enrol/finish": [500, { error: "Disk full" }] });
    await submit(el, "enrol");
    assert.equal(el.result.textContent, "Not enrolled: Disk full");
    assert.equal(el.state.textContent, NONE);
    assert.equal(el.enrol.hidden, false);
    assert.equal(el.enrol.button.disabled, false);
    assert.equal(el.shown.hidden, true);
  },
  // A retry that works after one that failed: the failure's words go.
  async failedThenEnrolled() {
    const { el } = run(factoryHTML, { "/enrol/begin": begin,
      "/enrol/finish": [[500, { error: "Disk full" }], [200, { recovery: "ABCD-EFGH", network: card(true) }]] });
    await submit(el, "enrol");
    assert.equal(el.result.textContent, "Not enrolled: Disk full");
    await submit(el, "enrol");
    assert.equal(el.result.textContent, "");
    assert.equal(el.recovery.textContent, "ABCD-EFGH");
  },
  // A recovery: the code and when the replacement applies, no card.
  async recovery() {
    const { el } = run(factoryHTML, { "/enrol/begin": begin, "/enrol/finish": [200, { recovery: "ABCD-EFGH", due: "10:10" }] });
    await submit(el, "enrol");
    assert.equal(el.result.textContent, "");
    assert.equal(el.due.textContent, "Your new passkey replaces the old one at 10:10. Come back to this page after that to finish.");
    assert.equal(el.network.hidden, true);
    assert.equal(el.state.textContent, ENROLLED);
  },
  // After a factory reset the owner is on the Owner network already.
  async afterReset() {
    const { el } = run(resetHTML, { "/enrol/begin": begin, "/enrol/finish": [200, { recovery: "ABCD-EFGH", network: card(false) }] });
    await submit(el, "enrol");
    assert.equal(el.result.textContent, "");
    assert.equal(el.enrol.hidden, true);
    assert.equal(statusOf(resetHTML), NONE);
    assert.equal(el.state.textContent, ENROLLED);
    shownOnly(el, ["net-kept"]);
  },
  async afterResetFailed() {
    const { el } = run(resetHTML, { "/enrol/begin": begin, "/enrol/finish": [500, { error: "Disk full" }] });
    await submit(el, "enrol");
    assert.equal(el.result.textContent, "Not enrolled: Disk full");
    assert.equal(el.enrol.hidden, false);
    assert.equal(el.enrol.button.disabled, false);
    assert.equal(el.network.hidden, true);
  },
  // A one-step enrol whose Finish answer is lost (#6821 L3/UX at
  // 45d9bbfc): after a factory reset, and on the first-boot screen
  // reopened once the setup Wi-Fi is replaced, Finish commits before it
  // answers, so the line claims neither and the owner reopens the page.
  async lostAnswerAfterReset() {
    const { el } = run(resetHTML, { "/enrol/begin": begin, "/enrol/finish": [0, null] });
    assert.equal(el.state.textContent, NONE);
    await submit(el, "enrol");
    assert.equal(el.state.textContent, UNKNOWN);
    assert.equal(el.result.textContent, "The enforcer's answer did not reach this phone, so this page cannot tell whether it enrolled your passkey. " + REOPEN);
    assert.doesNotMatch(el.result.textContent, /Not enrolled/);
  },
  async lostAnswerReplacedFactory() {
    const { el } = run(factoryHTML, { "/enrol/begin": begin, "/enrol/finish": [0, null] });
    await submit(el, "enrol");
    assert.equal(el.state.textContent, UNKNOWN);
    assert.equal(el.result.textContent, "The enforcer's answer did not reach this phone, so this page cannot tell whether it enrolled your passkey. " + REOPEN);
    assert.equal(el.enrol.button.disabled, false);
  },
  // A lost begin commits nothing: still not enrolled.
  async lostBegin() {
    const { el, posted } = run(factoryHTML, { "/enrol/begin": [0, null] });
    await submit(el, "enrol");
    assert.deepEqual(posted, ["/enrol/begin"]);
    assert.equal(el.state.textContent, NONE);
    assert.equal(el.result.textContent, "Not enrolled: Failed to fetch");
  },
  // A recovery whose Finish answer is lost: the current passkey stays in
  // force either way, and the reopened page shows whether one waits.
  async lostRecoveryAnswer() {
    const { el } = run(enrolledHTML, { "/enrol/begin": begin, "/enrol/finish": [0, null] });
    await submit(el, "enrol");
    assert.equal(el.state.textContent, ENROLLED);
    assert.equal(el.result.textContent, "The enforcer's answer did not reach this phone. Open this page again. If it says a new passkey is already waiting, it replaces yours at the time it shows, but its new recovery code did not reach this phone: after that time, open the home page, tap Make a new recovery code with your passkey and write the new code down. If nothing is waiting, try that same tap on the home page: if it shows a new code, the new passkey is already in force, so write the code down; if it is refused, nothing changed, so type the recovery code here again.");
    assert.equal(el.recovery.textContent, "");
  },
  async resetRefused() {
    const { el, ctx } = run(enrolledHTML, { "/enrol/reset": [403, { error: "wrong code" }] });
    await submit(el, "reset");
    assert.equal(el.result.textContent, "Not reset: wrong code");
    assert.equal(el.state.textContent, ENROLLED);
    assert.equal(ctx.reloaded, undefined);
  },
  // A reset whose answer is lost may have gone through (#6821 sweep at
  // 690b07f5): the line claims neither, and the reopened page's line tells.
  async resetAnswerLost() {
    const { el, ctx } = run(enrolledHTML, { "/enrol/reset": [0, null] });
    await submit(el, "reset");
    assert.equal(el.state.textContent, UNKNOWN);
    assert.equal(el.result.textContent, "The enforcer's answer did not reach this phone, so this page cannot tell whether it reset. Open this page again and read its Status line. If it says no passkey is enrolled, the reset went through: enrol a new passkey with the code inside the case. If it says your passkey is enrolled, nothing changed.");
    assert.doesNotMatch(el.result.textContent, /Not reset/);
    assert.equal(ctx.reloaded, undefined);
  },
  async resetDone() {
    const { el, ctx } = run(enrolledHTML, { "/enrol/reset": [200, { done: true }] });
    await submit(el, "reset");
    assert.equal(ctx.reloaded, true);
  },
  // Revoking the core's key cannot be undone, so the button asks first;
  // declined, nothing is posted and no tap is asked for (#4751).
  async revokeDeclined() {
    const { acts, posted } = run(homeHTML, {}, false);
    const b = acts.find(b => b.dataset.action === "revoke-core");
    assert.ok(b.dataset.confirm);
    await b.listeners.click();
    assert.deepEqual(posted, []);
    assert.equal(b.disabled, false);
  },
  async revokeConfirmed() {
    const { acts, posted, ctx } = run(homeHTML, { "/challenge": begin, "/act": [200, { done: true }] });
    await acts.find(b => b.dataset.action === "revoke-core").listeners.click();
    assert.deepEqual(posted, ["/challenge", "/act"]);
    assert.equal(ctx.reloaded, true);
  },
  // A new recovery code: its box shows the code once and says a new one
  // was made, not "Done." nor "Cancelled." (ENF-c-f4 item 4).
  async newRecoveryResult() {
    const { acts, ctx } = run(ownHTML, { "/challenge": begin, "/act": [200, { done: true, recovery: "ABCD-EFGH", rotated: true }] });
    const b = acts.find(b => b.dataset.action === "new-recovery");
    assert.ok(b, "no new-recovery button on the owner's home page");
    await b.listeners.click();
    const [said, code] = b.parentElement.children;
    assert.match(said, /^New code made\. Your old recovery code no longer works\./);
    assert.equal(code.textContent, "ABCD-EFGH");
    assert.equal(ctx.reloaded, undefined);
  },
  // A step that can be undone asks nothing before the tap.
  async clearAsksNothing() {
    const { acts, posted } = run(homeHTML, { "/challenge": begin, "/act": [200, { done: true }] }, false);
    const b = acts.find(b => b.dataset.action === "clear");
    assert.equal(b.dataset.confirm, undefined);
    await b.listeners.click();
    assert.deepEqual(posted, ["/challenge", "/act"]);
  },
};

// A case whose page.js promise never settles leaves Node nothing to wait
// on, so it exits early with the rest unrun: count the cases that ended.
let ended = 0;
process.on("exit", () => {
  if (ended !== Object.keys(cases).length) {
    console.error(`${ended} of ${Object.keys(cases).length} cases ended`);
    process.exitCode = 1;
  }
});
(async () => {
  for (const [name, f] of Object.entries(cases)) {
    try { await f(); } catch (e) { console.error(name + ": " + e.message); process.exitCode = 1; }
    ended++;
  }
})();
