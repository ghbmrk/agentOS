// Command agentos-quota-pool is the broker's disk quota step (IMG-quota-out-of-core, #6829; RES-4):
// run as root before each start of agentosd.service (its ExecStartPre=+-), it sets the hard
// limits of the two fixed pools of project IDs the broker's machines are given (quota.Pools), on
// the file system holding the machines' state, and exits. Setting a limit needs CAP_SYS_ADMIN;
// the broker only tags directories and reads statfs, and refuses a machine whose limit is not its
// pool's budget. It is its own binary so that the trusted core counts exactly what root runs here
// and none of the broker's import graph runs as root (tools/trusted_core.txt). Its defaults are
// agentosd's, so a unit that passes neither binary a sizing flag gives both the same budgets.
package main

import (
	"flag"
	"log"
	"os"

	"github.com/ghbmrk/agentos/broker/quota"
)

func main() {
	var stateDir, mode string
	var machineDiskMB, workerLayerMB int64
	flag.StringVar(&stateDir, "machines", "/var/lib/agentos/machines", "agentosd -machines: the machines' state, on the file system whose quotas are set")
	flag.StringVar(&mode, "disk-quota", "on", "agentosd -disk-quota: off sets nothing")
	flag.Int64Var(&machineDiskMB, "machine-disk-mb", quota.DefaultMachineDiskMB, "agentosd -machine-disk-mb: each machine's disk budget, MB")
	flag.Int64Var(&workerLayerMB, "worker-layer-mb", quota.DefaultWorkerLayerMB, "agentosd -worker-layer-mb: each worker's cap, MB; 0 is the machine budget")
	flag.Parse()
	log.SetFlags(0)
	if err := run(mode, stateDir, machineDiskMB, workerLayerMB); err != nil {
		log.Fatalf("agentos-quota-pool: %v", err)
	}
}

// run sets, with -disk-quota on, the limits of every pool machines kept in
// stateDir are given under those budgets, at the default inodes per machine.
func run(mode, stateDir string, machineDiskMB, workerLayerMB int64) error {
	switch mode {
	case "off":
		return nil
	case "on":
	default:
		return errMode(mode)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	fs, err := openPools(stateDir)
	if err != nil {
		return err
	}
	for _, p := range quota.Pools(machineDiskMB<<20, quota.WorkerLayerBytes(workerLayerMB), quota.DefaultLayerInodes) {
		if err := fs.SetPool(p); err != nil {
			return err
		}
	}
	return nil
}

type errMode string

func (e errMode) Error() string { return "-disk-quota=" + string(e) + ": want on or off" }

// openPools is quota.Open; a variable so a test without project quotas
// reads what the step sets.
var openPools = func(dir string) (interface{ SetPool(quota.Pool) error }, error) { return quota.Open(dir) }
