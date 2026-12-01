# VULN-debian-r13-f4-fu: the glibc -126765 records match the sweep, and the glibc exemption is tested for a library with a SONAME

Board section: Defects and later findings on surviving packages. SPEC EVL-5. Issue #6449.

**Sources:** the release items of the L3 review of #6382 (row #6299): item 1 (claim, EVL-5) and item 2 (mutation).

**Requirement IDs** (the builder writes the failing test first):
- **EVL-5** (SPEC): every accepted advisory's record states what the image's own scan shows.
- **F4FU-1** (L3 item 1): the `image/initrd` DEBIAN-CVE-2026-126765 record gives the counts the image job's import sweep prints on main after #6382 (`initrd:agentos/initrd glob:` line) and names libsystemd-core; the `image` record's "other files" count equals the `tree glob:` line's via count.
- **F4FU-2** (L3 item 2): a SONAME-bearing library that carries glibc marks is counted in `carries`, not as a glibc, so the mutant `if soname:` of `soname == GLIBC and GLIBC_PATH.match(shown)` fails a unit test.

**Design constraints:** no change to `image/import_sweep.py` or the allowlist; record prose and one test fixture only.

**Acceptance tests:**
- F4FU-1: reviewed text against the image job's sweep summary on main (no test; the counts are the run's notices).
- F4FU-2: `tests/test_image_import_sweep.py::UnimportedReachTest::test_a_library_with_a_soname_is_no_glibc` (fixture `libmarks.so.1` built with `-Wl,-soname,libmarks.so.1`); catches the `if soname:` mutant.

**Scope:** `assurance/vulncheck.json` (the two -126765 records), `tests/test_image_import_sweep.py`; this brief.

**Gate:** tier A (`tools/risk_tier.py`; the assurance record is a gate input): L3 on the strongest model, Security if `premerge.py --needs-mark` prints `mark`.

**Estimate:** under 60k tokens.
