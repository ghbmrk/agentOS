package main

import (
	"os"
	"regexp"
	"strconv"
	"testing"

	"github.com/ghbmrk/agentos/broker/quota/pool"
)

// REQ: RES-4
//
// IMG-quota-out-of-core (#6829): agentos-quota-pool, the step before the
// broker, sets the pools' limits from pool.Default*; agentosd's own
// defaults must be the same budgets, or every machine stays off.
func TestTheBrokersDiskDefaultsAreTheQuotaStepsOnes(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	for flag, want := range map[string]int64{"machine-disk-mb": pool.DefaultMachineDiskMB, "worker-layer-mb": pool.DefaultWorkerLayerMB} {
		m := regexp.MustCompile(`"` + flag + `", (\d+),`).FindSubmatch(src)
		if m == nil {
			t.Fatalf("no -%s default in main.go", flag)
		}
		if got, _ := strconv.ParseInt(string(m[1]), 10, 64); got != want {
			t.Fatalf("-%s defaults to %d, the quota step's to %d", flag, got, want)
		}
	}
	if workerLayerBytes(4096) != pool.WorkerLayerBytes(4096) || workerLayerBytes(0) != 0 {
		t.Fatal("agentosd reads -worker-layer-mb as the quota step does not")
	}
}
