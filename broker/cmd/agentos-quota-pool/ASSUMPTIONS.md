# agentos-quota-pool: assumptions

Built for IMG-quota-out-of-core (#6829) against RES-4 and KRN-2. `agentos-quota-pool` is the broker's disk quota step: `agentosd.service` runs it as `ExecStartPre=+-` before the broker. It and `broker/quota/pool` are `root` lines of `tools/trusted_core.txt`. Each row is a reading a later change could overturn.

| # | Assumption | Basis | If it changes |
|---|---|---|---|
| QPOOL-trust-1 | **Root runs only this binary's code.** It links `broker/quota/pool` (limit setting only; tagging and reading stay in `broker/quota`, outside the core) and the standard library, not the broker's import graph. `tests/test_trusted_root_steps.py` fails when a unit's `+` command runs an agentOS binary that is not a trusted-core root. | KRN-2, D-310 | — |
| QPOOL-defaults-1 | **Its defaults are agentosd's.** `-machines`, `-machine-disk-mb` and `-worker-layer-mb` default to agentosd's values (`pool.DefaultMachineDiskMB`, `pool.DefaultWorkerLayerMB`), and the inode budget is vm's default (`pool.DefaultLayerInodes`). The unit passes no sizing flag to either binary (`tests/test_image_quota.py`), so both read the same budgets. A drift fails closed: the broker keeps machines off (`vm.ErrQuotaLimit`). | RES-4 | A unit that sizes the broker passes the same flags to this step. |
| QPOOL-links-1 | **The state directory's path is not opened link-free.** `os.MkdirAll(-machines)` follows links in components under `/var/lib/agentos`, which the broker can write, so a compromised broker could point the next boot's limits at another file system. Only fixed IDs and fixed budgets are set there. Release row #6842. | KRN-2 | #6842 opens the path with `RESOLVE_NO_SYMLINKS`. |
