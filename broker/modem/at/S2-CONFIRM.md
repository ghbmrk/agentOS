# What S2 must confirm before the driver is final

The driver's vendor commands, interface numbers and URC formats come from
the vendors' AT manuals and the S2 test kit (`spikes/S1S2-testkit`); the
simulator (`atsim`) encodes the same readings. These are the points only
the real modems can settle. Each names the S2 result that answers it, or
the extra reading to take while S2 runs, and the change if it fails.

| # | Check | Evidence from S2 | If it fails |
|---|---|---|---|
| C1 | Calls work at all on Mark's carrier: IMS registered, so VoLTE calls connect (most carriers have shut down 3G voice). | `ims_registration`, `call_out`, `call_in` | No voice: MVP is text-only (PLAN S2 fallback); the driver's SMS path stands. |
| C2 | `AT+CGMM` answers `EC25` or `EG25…` on the Quectel and `SIMCOM_SIM7600G-H` on the SIMCom. | `modem` line (manufacturer, model) | Add the string to `Profile.Models`. |
| C3 | The AT port is USB interface 2 on both modems; the SIMCom audio port is interface 4. | Extra: `ls -l /sys/bus/usb-serial/devices/` with the modem in | Change `ATInterface` / `AudioInterface`. |
| C4 | Quectel: the UAC flag is the last field of `AT+QCFG="usbcfg"`, the modem re-enumerates with a sound card after `AT+CFUN=1,1`, and `AT+QPCMV=1,2` puts call audio on it at 8 kHz S16_LE mono. | `quectel_uac`, `audio_route uac <card>`, Quectel `call_*` PASS | Fix `EnsureUAC` or `AudioOn`. |
| C5 | SIMCom: `AT+CPCMFRM=0` is accepted, `AT+CPCMREG=1` works only once the call is connected, and PCM flows on the audio port at 20 ms per 320 bytes with no underrun. | `audio_route serial <tty>`, SIMCom `call_*` PASS and seconds of uplink | Drop `CPCMFRM` from `Init`; adjust pacing. |
| C6 | **Keypad source.** On a VoLTE call, the owner's key presses appear as tones in the uplink audio. | `call_out` / `call_in`: "decoded keypad" equals the digits sent | If audio is fine but keys are missing, set `Keys: KeysModem` for that vendor and confirm the URC format (C7). |
| C7 | The modems' DTMF reports: Quectel `+QTONEDET: <ASCII code>` after `AT+QTONEDET=1`; SIMCom `+RXDTMF: <key>` after `AT+DDET=1`. Only needed if C6 fails. | Extra: enable it, press keys, read the AT port | Fix `Profile.Key`. |
| C8 | Calls show in `AT+CLCC` with mode 0 and the caller's number while ringing (caller ID on), and `AT+CHUP` ends them on both modems. | `call_in` answered only for the owner's number | Fall back to `+CLIP` for the number; `ATH` is already the hangup fallback. |
| C9 | Texts: `AT+CPMS="ME","ME","ME"` is accepted, `+CMTI` arrives on the AT port, and a long text from the owner's phone (two or more segments) arrives whole. | `sms_in` PASS; extra: send a 200-character text | SIM storage is the fallback already; fix URC routing (`AT+QURCCFG`, SIMCom port). |
| C10 | The keypad gate on real speech: muting stays near the key presses (a few frames each) and ordinary speech is never decoded as a key. | Extra: the recorded `call-*.raw` files in `private/`, run through `at.Decode` and the gate offline | Retune the gate's loose test. |
| C11 | The modem restart after `AT+CFUN=1,1` takes under the 20 s the kit allows. | `quectel_uac` then registration | Lengthen the reopen wait. |
| C12 | How the carrier presents the owner's number on texts and calls: international (`+…`), national, or with a trunk prefix. The driver writes all three as E.164 (M15). | Extra: on the stick, the type of the `sms_in` sender and of the `call_in` caller | Add the carrier's form to `E164`. |
| C13 | `AT+QCCID` (Quectel) and `AT+CICCID` (SIMCom) return the SIM serial; `AT+CPIN?`, `AT+CEREG?` and `AT+CSQ` answer in the 27.007 form. | Extra: run each once | Fix `readICCID` or `status.go`. |
| C14 | SIMCom: `AT+CTZU=1` is accepted, and `AT+CCLK?` follows network time once registered (`+CCLK: "yy/MM/dd,hh:mm:ss±zz"`, local time with the zone in quarter hours); after a power cycle with no network it shows a date before 2025. | Extra: `AT+CCLK?` before and after registering, against a phone's clock | Read the `*PSUTTZ` network-time notice instead (TIM-1, clock K2). |
| C15 | Quectel: `AT+QLTS=1` answers `+QLTS: ""` before the network sends a time and UTC after it; Mark's carrier sends network time at all. | Extra: `AT+QLTS=1` and `AT+QLTS=2` once registered | No carrier time: the box runs on NTP alone (`NetworkOnly`, clock K4). |
| C16 | Carrier time against a phone's clock across a day on Mark's carrier, including a DST change if one falls in the test window: the skew stays well inside the 5-minute tolerance (clock K3). | Extra: `NetworkTime` every 15 min for a day, against NTP | Raise `DefaultTolerance`, or treat the carrier as NetworkOnly when it drifts (clock K3, K8). |
| C17 | Module clock drift without network time updates: with the antenna off (no network time arriving), `NetworkTime` against NTP over a day on both modems. | Extra: `NetworkTime` every 15 min for a day, antenna disconnected after the first reading | If drift nears the tolerance within a day, treat a reading as no carrier time once it may be stale (clock K10). |
| C18 | **The speed-dial token on a real call.** A contact on the owner's flip phone stored as the box's number, a pause (`,` or `p`), a synthetic test token and `#` keys the token once the VoLTE call connects; the driver decodes every key (C6 or C7); `call.Serve` with `Config.Token` reads it and runs the call at P2, and the same call dialled by hand, or with a wrong token, runs at P0. Also time how long the phone's pause is. | Extra: three calls (contact, by hand, wrong token), the rung each `call.Serve` returns, and the time from connect to `#` | No token on calls: Mark picks the fallback before any call reads private content (VOICE-ro-a-C2). |

Recordings stay in the kit's `private/` folder and never leave the drive;
C10 is run on the drive or by Mark, not uploaded.

The S2 kit (`spikes/S1S2-testkit`, `s2.py`) takes the readings for C3, C7, C9 and C11 to C15 in the same run, so Mark only inserts the SIM, replies to one text, answers one call and makes one call. C10's speech part is in the run; its gate check on the recordings stays offline, and C16, C17 and C18 stay separate runs.
