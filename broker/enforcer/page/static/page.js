// The page's only script: asks the phone's passkey for one tap over the
// challenge the enforcer drew, and posts the assertion back to this origin.
"use strict";
const b64u = {
  dec: s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0)),
  enc: b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""),
};
const say = t => { document.getElementById("result").textContent = t; };

// Each enrolment screen states on its Status line whether a passkey is in
// force, so every fallback keys the owner's next step to that one line
// rather than to which code a form asks for (#6821 step back). The server
// draws the line; the script redraws it only when an answer settles it.
const ENROLLED = "Status: your passkey is enrolled.", NONE = "Status: no passkey is enrolled.",
  UNKNOWN = "Status: not known on this page.";
const state = t => { document.getElementById("state").textContent = t; };
const LOST_RECOVERY = "The enforcer's answer did not reach this phone. Open this page again. " +
  "If it says a new passkey is already waiting, it replaces yours at the time it shows, but its new recovery code did not reach this phone: " +
  "after that time, open the home page, tap Make a new recovery code with your passkey and write the new code down. " +
  "If nothing is waiting, try that same tap on the home page: if it shows a new code, the new passkey is already in force, so write the code down; " +
  "if it is refused, nothing changed, so type the recovery code here again.";
const REOPEN = "Open this page again, on the Owner Wi-Fi or, if it is not there, the setup Wi-Fi, and read its Status line. " +
  "If it says your passkey is enrolled, open the home page and tap Make a new recovery code with your passkey. " +
  "If it says no passkey is enrolled, enrol with the code inside the case.";

async function tap(challenge, rp) {
  const c = await navigator.credentials.get({ publicKey: {
    challenge: b64u.dec(challenge), rpId: rp, userVerification: "required", timeout: 120000 } });
  const r = c.response;
  return { authenticator_data: b64u.enc(r.authenticatorData), client_data_json: b64u.enc(r.clientDataJSON),
    signature: b64u.enc(r.signature) };
}

// post sends body to path on this origin. With ms, an answer not back in
// time is given up as lost: the request rejects with no body.
async function post(path, body, ms) {
  // The screen's anti-forgery token, sent with the cookie the screen set.
  const token = document.querySelector('meta[name="enforcer-token"]').content;
  const ac = ms ? new AbortController() : null;
  const timer = ac && setTimeout(() => ac.abort(), ms);
  try {
    const res = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json", "X-Enforcer-Token": token },
      body: JSON.stringify(body), credentials: "same-origin", signal: ac ? ac.signal : undefined });
    const j = await res.json();
    if (!res.ok) { const e = new Error(j.error || res.statusText); e.body = j; e.status = res.status; throw e; }
    return j;
  } finally { if (timer) clearTimeout(timer); }
}

// enrol makes a passkey on this enforcer's name, then has it sign the
// enforcer's challenge, which shows the enforcer it holds the key. A first
// enrolment's answer is the join step: the Owner Wi-Fi's card, with the
// tap kept (retry) to send again from that network after the switch.
async function enrol(code, rp) {
  const user = crypto.getRandomValues(new Uint8Array(16));
  const c = await navigator.credentials.create({ publicKey: {
    challenge: crypto.getRandomValues(new Uint8Array(32)), rp: { id: rp, name: "Home enforcer" },
    user: { id: user, name: "owner", displayName: "Home owner" },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    authenticatorSelection: { residentKey: "required", userVerification: "required" }, timeout: 120000 } });
  if (c.response.getPublicKeyAlgorithm() !== -7) throw new Error("this passkey's kind is not one the enforcer takes");
  const b = await post("/enrol/begin", { code, public_key: b64u.enc(c.response.getPublicKey()) });
  const g = await navigator.credentials.get({ publicKey: {
    challenge: b64u.dec(b.challenge), rpId: b.rp_id, userVerification: "required", timeout: 120000,
    allowCredentials: [{ type: "public-key", id: c.rawId }] } });
  const r = g.response;
  const fin = { id: b.id, authenticator_data: b64u.enc(r.authenticatorData),
    client_data_json: b64u.enc(r.clientDataJSON), signature: b64u.enc(r.signature) };
  // Finish may commit before its answer is lost: mark that loss, which
  // leaves the enrolment unknown, apart from a refusal or a lost begin.
  let res;
  try { res = await post("/enrol/finish", fin); }
  catch (e) { if (!e.body) e.lost = true; throw e; }
  if (res.join) res.retry = fin;
  return res;
}

// drawQR draws a QR code's modules into an SVG element, with the standard
// four-module quiet zone.
function drawQR(svg, q) {
  const n = q.size + 8, ns = svg.namespaceURI; // the SVG namespace, from the element itself
  svg.setAttribute("viewBox", "0 0 " + n + " " + n);
  svg.setAttribute("shape-rendering", "crispEdges");
  svg.replaceChildren(); // the card may be drawn twice: at the join step and at the end
  for (let y = 0; y < q.size; y++) for (let x = 0; x < q.size; x++) {
    if (q.modules[y * q.size + x] !== "1") continue;
    const r = document.createElementNS(ns, "rect");
    r.setAttribute("x", x + 4); r.setAttribute("y", y + 4); r.setAttribute("width", 1); r.setAttribute("height", 1);
    svg.appendChild(r);
  }
}

// pending is the join step's tap, sent again once the phone is on the
// Owner Wi-Fi; pw is the card's password, for the last-four check.
let pending = null, pw = "";

// shown shows an enrolment's answer: the recovery code, when the
// replacement applies, and the Owner network's card. The join step shows
// the card alone, then asks for its last four characters before it offers
// the switch.
function shown(r) {
  // An enrolling answer: the join step enrols nothing; any other answer
  // means a passkey is in force (a recovery's new one replaces it later).
  state(r.join ? NONE : ENROLLED);
  for (const f of document.querySelectorAll("form")) f.hidden = true;
  document.getElementById("shown").hidden = false;
  document.getElementById("recovery-box").hidden = !r.recovery;
  if (r.recovery) document.getElementById("recovery").textContent = r.recovery;
  if (r.due) document.getElementById("due").textContent =
    "Your new passkey replaces the old one at " + r.due + ". Come back to this page after that to finish.";
  const n = r.network;
  if (n) {
    document.getElementById("network").hidden = false;
    // The join step comes before the setup Wi-Fi goes; after a factory
    // reset the owner is already on the Owner Wi-Fi.
    document.getElementById("net-join").hidden = !r.join;
    document.getElementById("net-new").hidden = !!r.join || !n.setup_replaced;
    document.getElementById("net-kept").hidden = !!r.join || !!n.setup_replaced;
    document.getElementById("rejoin").hidden = !r.join;
    document.getElementById("finish").hidden = true;
    document.getElementById("ssid").textContent = n.ssid;
    document.getElementById("password").textContent = n.password;
    if (n.qr) drawQR(document.getElementById("qr"), n.qr);
    else document.getElementById("qr").hidden = true;
    pw = n.password.replace(/ /g, "");
    document.getElementById("last4").value = "";
    document.getElementById("joined").hidden = true;
  }
}

document.addEventListener("DOMContentLoaded", () => {
  const l4 = document.getElementById("last4");
  if (l4) l4.addEventListener("input", e => {
    document.getElementById("joined").hidden = !pw || e.target.value.replace(/ /g, "").toUpperCase() !== pw.slice(-4).toUpperCase();
  });
  const ef = document.getElementById("enrol");
  // The enrol form takes the case code on a screen with no passkey in
  // force, and a recovery code on one with a passkey in force.
  const recovering = ef && document.getElementById("state").textContent === ENROLLED;
  if (ef) ef.addEventListener("submit", async e => {
    e.preventDefault();
    const btn = ef.querySelector("button");
    btn.disabled = true;
    try {
      const r = await enrol(ef.elements.code.value, ef.dataset.rp);
      if (r.join) pending = r.retry;
      shown(r); say("");
    } catch (err) {
      btn.disabled = false;
      if (!err.lost) { say("Not enrolled: " + err.message); return; }
      // A lost Finish answer may follow a commit (#6821 L3/UX at 45d9bbfc).
      // A recovery leaves the current passkey in force either way, and
      // only a waiting replacement shows that line on the reopened page.
      // A committed recovery spent the typed code, and its replacement code
      // went out only in the lost answer (#6821 UX at 690b07f5).
      if (recovering) { say(LOST_RECOVERY); return; }
      state(UNKNOWN);
      say("The enforcer's answer did not reach this phone, so this page cannot tell whether it enrolled your passkey. " + REOPEN);
    }
  });
  // The switch drops the setup Wi-Fi, often before its answer reaches the
  // phone, so only a refusal the enforcer sent stops the next step; one
  // saying a switch is already running does not.
  const hb = document.getElementById("handover");
  if (hb) hb.addEventListener("click", async () => {
    hb.disabled = true;
    say("Switching to your Owner Wi-Fi. This takes up to a minute.");
    // A dead socket must not hold the step: past the push's longest wait,
    // the answer counts as lost.
    try { await post("/enrol/handover", { id: pending.id }, 60000); }
    catch (err) {
      if (err.status === 410) {
        // The kept tap expired or a restart dropped it: no retry can work.
        document.getElementById("rejoin").hidden = true;
        state(UNKNOWN);
        say("Not switched: this enrolment has ended. " + REOPEN + " Enrolling again shows the same Owner Wi-Fi.");
        return;
      }
      if (err.body && !err.body.switching) { say("Not switched: " + err.message + ". The setup Wi-Fi is still on; try again in a minute."); hb.disabled = false; return; }
    }
    document.getElementById("rejoin").hidden = true;
    document.getElementById("finish").hidden = false;
    say("");
  });
  const fb = document.getElementById("finish-enrol");
  if (fb) fb.addEventListener("click", async () => {
    fb.disabled = true;
    try {
      const r = await post("/enrol/finish", pending);
      if (r.join) {
        // The switch did not finish and the setup Wi-Fi came back.
        shown(r); hb.disabled = false;
        say("The switch did not finish, so the setup Wi-Fi is still on. Join it again, then type the last four characters and switch.");
      } else if (r.enrolled) {
        // The same tap again after an enrolment whose answer was lost.
        pending = null; document.getElementById("finish").hidden = true;
        state(ENROLLED);
        document.getElementById("net-join").hidden = true;
        document.getElementById("net-new").hidden = false;
        say("Enrolled: your passkey is in force, but its recovery code did not reach this phone. On the Owner Wi-Fi, open the home page, tap Make a new recovery code with your passkey and write the new code down.");
        return;
      } else { pending = null; shown(r); say(""); }
    } catch (err) {
      // A Finish refused as switching enrolled nothing. Any other refusal,
      // or a lost answer, has more than one cause (an enrolment that
      // ended, or one that took effect with its answer lost), so the
      // Status line claims neither and a refusal sends the owner to the
      // reopened page's own Status line.
      if (err.body && err.body.switching) say("The switch to your Owner Wi-Fi is still running. Join the Owner Wi-Fi shown above, then tap Finish enrolling again.");
      else {
        state(UNKNOWN);
        say(err.body ? "Finish enrolling was refused: " + err.message + ". " + REOPEN
          : "This page cannot be reached yet. Join the Owner Wi-Fi shown above, then tap Finish enrolling again.");
      }
    }
    fb.disabled = false;
  });
  const rf = document.getElementById("reset");
  if (rf) rf.addEventListener("submit", async e => {
    e.preventDefault();
    if (!confirm("Reset? Your current passkey and recovery code stop working.")) return;
    try { await post("/enrol/reset", { code: rf.elements.code.value }); location.reload(); }
    catch (err) {
      if (err.body) { say("Not reset: " + err.message); return; }
      // The reset commits before it answers, so a lost answer may follow it.
      state(UNKNOWN);
      say("The enforcer's answer did not reach this phone, so this page cannot tell whether it reset. Open this page again and read its Status line. " +
        "If it says no passkey is enrolled, the reset went through: enrol a new passkey with the code inside the case. If it says your passkey is enrolled, nothing changed.");
    }
  });
  const a = document.getElementById("approve");
  if (a) a.addEventListener("click", async () => {
    a.disabled = true;
    try {
      // A device's sealed secret rides the link's fragment, which the
      // browser never sent; it goes back with the tap (ENF decision 10).
      const sealed = a.dataset.sealed ? { sealed: location.hash.slice(1) } : {};
      const r = await post("/approve", { id: a.dataset.id, ...sealed, ...(await tap(a.dataset.challenge, a.dataset.rp)) });
      say(r.applied ? "Applied." : "Approved. It applies at " + r.due + " unless you cancel it on the home page.");
    } catch (e) { say("Not approved: " + e.message); }
  });
  const d = document.getElementById("do");
  if (d) d.addEventListener("click", async () => {
    d.disabled = true;
    try {
      await post("/do", { id: d.dataset.id, ...(await tap(d.dataset.challenge, d.dataset.rp)) });
      say("Done.");
    } catch (e) { say("Not done: " + e.message); }
  });
  for (const b of document.querySelectorAll("button.act")) b.addEventListener("click", async () => {
    if (b.dataset.confirm && !confirm(b.dataset.confirm)) return; // a step that cannot be undone
    b.disabled = true;
    try {
      const c = await post("/challenge", { action: b.dataset.action, target: b.dataset.target });
      const r = await post("/act", { id: c.id, action: b.dataset.action, ...(await tap(c.challenge, c.rp_id)) });
      if (r.recovery) {
        // The used recovery code is spent; its replacement shows only now,
        // where the owner just tapped.
        const box = b.parentElement, code = document.createElement("p");
        box.replaceChildren(code);
        code.className = "code";
        code.textContent = r.recovery;
        box.prepend((r.rotated ? "New code made." : "Cancelled.") + " Your old recovery code no longer works. Write down this new one and keep it safe at home. It is shown only now.");
        return;
      }
      say("Done.");
      location.reload();
    } catch (e) { say("Not done: " + e.message); b.disabled = false; }
  });
});
