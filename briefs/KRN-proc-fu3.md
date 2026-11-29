# KRN-proc-fu3: release findings on broker/kernel/proc from the #6391 reviews

Board row: issue #6427. Source: the L3 release items on #6391 (row #6367). Class: release. Tier: A (`broker/kernel/proc`). Builder: strongest model. Usage estimate: 40k tokens.

## Requirements

- **FU3-1** (LOG-4) `FileKeys.Get` refuses a key file that opens under the log key but holds a plaintext not 32 bytes long, with `ErrKeyFile` and no key. Failure path: removing the `len(pt) != len(k)` guard survives every test, and a short plaintext would be returned as a zero-padded key.
- **FU3-2** (BAK-1) A left snapshot that `dropSnaps` cannot remove fails the start with the removal's error, and the snapshot stays on disk for the next start. Failure path: a swallowed `RemoveAll` error starts a kernel over a snapshot it believes gone.
- **FU3-3** `Backup`'s comment on `over` says what the code does now (no deferred call; a panic in `writeOne` leaves `bk.writing` set).
- **FU3-4** `RunKernel` copies the clerk root only for a run with clerk-key sockets (`clerkRoot`). Failure path: a non-clerk run holds a second copy of the root it never uses.

**Acceptance tests** (`broker/kernel/proc/zz_procfu3_test.go`): FU3-1 `TestFileKeysGetRefusesAPlaintextNotAKeyLong`; FU3-2 `TestALeftSnapshotThatWillNotGoFailsTheStart` (plain user only, as CI runs); FU3-4 `TestClerkRootIsCopiedOnlyForClerkRuns`.

**Revert mutants** (each turns its test red): drop the length operand; drop the `errors.Join` of `RemoveAll`; make `clerkRoot` copy unconditionally.

## Scope

`broker/kernel/proc/keytable.go`, `backup.go`, `kernelmain.go`, `zz_procfu3_test.go`, `ASSUMPTIONS.md`, `MUTANTS-EQUIVALENT`, `briefs/KRN-proc-fu3.md`.

## Done

CI green; FU3-1, FU3-2 and FU3-4 covered by passing tests; FU3-3 by the diff.
