# ENF-l-ap-two-step: show the Owner Wi-Fi card before the hand-over, then enrol from the Owner network

Board section: Devices, hardware and image (SPEC §13-14). Work item #6338, a release item from #6013 (ENF-l-b2 part a): UX lens point 1 (comment 6924206304), options in comment 6924686897, option B "Two steps".

**Problem, checked on main 7cb84b97:** `enrol.Book.Finish`, with no passkey in force, calls `Network.Replace`. `apNet.Replace` (`broker/cmd/agentos-enforcer/apnet.go`) pushes the four networks and waits until every access point holds them, so the setup network is gone before the answer is written. The phone is on the setup network, so the answer, which carries the Owner Wi-Fi card and the only showing of the recovery code, can be lost. The owner then has a passkey in force but has seen neither secret. #6013 shipped the interim: the owner's guide section "If setup ends before you see your Wi-Fi password".

**Requirements:** NET-4 (Enrolment and recovery), HW-10 (the owner sees the Owner Wi-Fi password and the recovery code), enrol ASSUMPTIONS ENF-c-7 (the sticker never outlives an enrolment).

1. `enrol.Network` gains `Prepare() (Card, error)`: it makes and saves the four networks' passwords, pushes nothing, and returns the Owner card. `apNet.Prepare` is the first half of today's `Replace`; `Replace` is unchanged apart from reusing it.
2. With no passkey in force and the setup network not yet replaced (`Replaced()` false), `Finish` checks the tap, calls `Prepare`, and returns the card with a new `ErrJoinOwner`. Nothing is enrolled, nothing is saved in the book, no recovery code is made, and the ticket is kept: marked proved and its life renewed (`TicketLife`).
3. `Book.Handover(id)` takes only a kept, proved, unexpired ticket, runs `Network.Replace` (push and await, unchanged) and renews the ticket. Anyone else on the setup network cannot drop it: the ticket proves the case code and the new passkey's tap. The page serves it as `POST /enrol/handover` (an enrolment post, same CSRF and network rules as `/enrol/finish`).
4. page.js shows the card with the join wording, runs the last-four check, and only then offers "Switch to this Wi-Fi", which POSTs `/enrol/handover`. Its answer may be lost, since the push drops the setup network: whatever comes back, except an explicit refusal, the screen says to join the Owner network and tap "Finish enrolling", which posts the same assertion to `/enrol/finish` again. An explicit refusal (the push failed and was undone) re-offers the switch.
5. On that retry `Replaced()` is true, so `Finish` enrols (`Replace` returns the same card, pushing nothing) and shows the recovery code and the card. A page reload loses the kept assertion; the owner then enrols again with the case code, which also enrols at once.
6. ENF-c-7 reads "enrolled only from the Owner network": a passkey with none in force enrols only once `Replaced()` is true, so the sticker still never outlives an enrolment. The old "card goes back with the error" branch of `Finish` goes (it can no longer happen: the enrolling `Finish` always runs after the replacement), and the page's error-with-card path with it.
7. The owner's guide section #6013 added is reworded for the two steps.

**Scope:** `broker/enforcer/enrol/{enrol.go,enrol_test.go,zz_twostep_test.go,ASSUMPTIONS.md}`, `broker/enforcer/page/{enrol.go,server.go,static/page.js,templates/enrol.html,enrol_test.go,zz_joinstep_test.go,pagejs_test.go,testdata/pagejs.js,csrf_test.go}`, `broker/cmd/agentos-enforcer/{apnet.go,apnet_test.go,lifecycle_test.go,ASSUMPTIONS.md}`, `docs/owners-guide.md`, this brief.

**Acceptance tests:**
- NET-4, HW-10: `enrol::TestFirstFinishShowsCardEnrolsNothing`. The first `Finish` returns `ErrJoinOwner` with the Owner card, the setup network still up, no passkey, no recovery code, no alert; a `Finish` with the same tap after `Handover` enrols and shows the recovery code. Catches an enrolment before the owner can have seen the card.
- ENF-c-7: `enrol::TestHandoverNeedsProvedTicket`. `Handover` refuses an unknown, unproved (only begun) or expired ticket and pushes nothing. Catches a setup-network stranger dropping the network before the owner has the card.
- ENF-c-7: `enrol::TestSetupNetworkReplacedAtEnrolment` (updated). No passkey enrols while the setup network is up; a failed `Replace` enrols nothing.
- NET-4: `agentos-enforcer::TestLifecycle/enrolment answer lost at hand-over`. A fake access point drops the page client once the four networks are applied: the card arrives on the setup network, the hand-over's answer is lost, and the recovery code is shown after the rejoin. Catches the #6013 UX 1 failure path.
- NET-4: `agentos-enforcer::TestLifecycle/enrolment` (updated to the two steps, through the shared `browser.enrol` helper).
- NET-4: `page::TestEnrolJoinStep`. `/enrol/finish` answers the join step with `join` and the card and no recovery code; `/enrol/handover` exists only as an enrolment post.

**Guard files:** none.

**Dependencies:** #6013 merged. `cmd/agentos-enforcer` edits are serial with ENF-l-b2 parts b and c (none open at writing).

**Tier / gate:** tier A (`broker/enforcer`, `broker/cmd/agentos-enforcer`): L3 on the strongest model, the lens screen (UX, Potency) and a separate Security accept.

**Usage estimate:** one session, about 90k.
