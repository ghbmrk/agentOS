// Command agentos-enforcer is the enforcer's daemon (briefs/ENF.md slice
// l, ENF-l-a #3670): it wires the policy engine, the page, enrolment, the
// channel, the firewall, the alerts and the head copies into one process
// on the enforcer box, and owns the lifecycle matrix (lifecycle_test.go).
//
// It is enforcer code (brief decision 1, broker/daemon/arc2_test.go): it
// links the enforcer's packages, broker/kernel/key and x/sys/unix for
// CLOCK_BOOTTIME, and nothing else of agentOS.
//
//	agentos-enforcer -state DIR -provision CASEFILE -ap-setup SETUPFILE   first boot only
//	agentos-enforcer -state DIR -channel-pub          print the channel key
//	agentos-enforcer -state DIR -ap-pub               print the access points' login key
//	agentos-enforcer -state DIR -pair-pub             print the pairing key devices' secrets are sealed to
//	agentos-enforcer -state DIR -config FILE          run
//
// The case code and the setup network's password (the sticker's) are read
// from files, never an argument or the environment. The access points
// are wired (apnet.go, ENF-l-b2 part a), as are the resolver, the pair
// relay, Wake-on-LAN and the byte caps (ENF-l-b1), and the radio stacks,
// device secrets and the bulb (radios.go, light.go, ENF-l-b2 part b);
// ENF-l-b2 part c wires the asserted actions and locks. The binary is also
// each Go radio stack's process (radios.go). Its assumptions are in
// ASSUMPTIONS.md.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	dnsrun "github.com/ghbmrk/agentos/broker/enforcer/dns/run"
	"github.com/ghbmrk/agentos/broker/enforcer/mdns"
	"github.com/ghbmrk/agentos/broker/enforcer/nft/load"
	"github.com/ghbmrk/agentos/broker/enforcer/offload"
	"github.com/ghbmrk/agentos/broker/enforcer/radio/ble"
	"github.com/ghbmrk/agentos/broker/enforcer/radio/confine"
	"github.com/ghbmrk/agentos/broker/enforcer/radio/thread"
	"github.com/ghbmrk/agentos/broker/enforcer/traffic"
	"github.com/ghbmrk/agentos/broker/enforcer/wol"
)

// init keeps the main goroutine on the main thread, and every other
// goroutine off it. confine runs each step inside a radio stack's network
// namespace on a goroutine that locks its thread, moves it there and
// exits locked, so the runtime ends that thread; it never ends the main
// thread, though, and would park it for good in the stack's namespace,
// which then outlives the stack and is what /proc/<pid>/net shows (#5159).
func init() {
	runtime.LockOSThread()
}

func main() {
	// A confined start of a radio stack confines itself here and execs
	// the stack; it never returns (radio ENF-k-5).
	confine.Trampoline()
	if stack := stackMain(os.Args[1:]); stack != nil {
		if err := stack(); err != nil {
			fmt.Fprintln(os.Stderr, os.Args[1]+":", err)
			os.Exit(1)
		}
		return
	}
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "agentos-enforcer:", err)
		os.Exit(1)
	}
}

// stackMain is the Go radio stack args start, run after Trampoline
// confined it (radios.go); nil for the daemon itself.
func stackMain(args []string) func() error {
	switch {
	case len(args) > 0 && args[0] == bleArg:
		return func() error { return ble.Main(args[1:]) }
	case len(args) == 1 && args[0] == thread.AdapterArg:
		return thread.Adapter
	}
	return nil
}

// getuid is os.Getuid; a test replaces it to see run refuse root.
var getuid = os.Getuid

func run(args []string) error {
	fs := flag.NewFlagSet("agentos-enforcer", flag.ContinueOnError)
	state := fs.String("state", "", "the enforcer's state directory (mode 0700, owned by this user)")
	cfgPath := fs.String("config", "", "the enforcer's configuration file (JSON)")
	provision := fs.String("provision", "", "first boot: provision enrolment with the case code in this file, then exit")
	pub := fs.Bool("channel-pub", false, "print the enforcer's channel public key (base64) for the core to pin, then exit")
	apSetup := fs.String("ap-setup", "", "with -provision: the setup network's Wi-Fi password, the sticker's, in this file")
	apPub := fs.Bool("ap-pub", false, "print the enforcer's SSH public key for the access points' authorized_keys, then exit")
	pairPub := fs.Bool("pair-pub", false, "print the enforcer's pairing key (base64), which safety-list devices' secrets are sealed to, then exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *state == "" {
		return errors.New("-state is required")
	}
	if getuid() == 0 {
		return errors.New("refusing to run as root: run as the enforcer's own user with CAP_NET_ADMIN and CAP_NET_BIND_SERVICE")
	}
	if err := checkStateDir(*state); err != nil {
		return err
	}
	switch {
	case *provision != "":
		return provisionFiles(*state, *provision, *apSetup)
	case *apPub:
		s, err := apSSHKey(fileStore{path: filepath.Join(*state, fileAPSSH)}, nil)
		if err != nil {
			return err
		}
		fmt.Println(authorizedKey(s))
		return nil
	case *pairPub:
		// Read only: the daemon makes the key at its first start, as its
		// own user, so this command never writes a file another user owns.
		store := fileStore{path: filepath.Join(*state, filePairKey)}
		if b, err := store.Load(); err != nil || b == nil {
			return errors.Join(errors.New("no pairing key yet: start the enforcer once first"), err)
		}
		k, err := pairingKey(store, nil)
		if err != nil {
			return err
		}
		fmt.Println(base64.StdEncoding.EncodeToString(k.Recipient().Bytes()))
		return nil
	case *pub:
		k, err := channelKey(fileStore{path: filepath.Join(*state, fileChannelKey)}, nil)
		if err != nil {
			return err
		}
		fmt.Println(base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey)))
		return nil
	}
	b, err := os.ReadFile(*cfgPath)
	if err != nil {
		return err
	}
	cfg, err := parseConfig(b)
	if err != nil {
		return err
	}
	logger := log.New(os.Stderr, "", 0)
	if bootTime() == 0 {
		return errors.New("CLOCK_BOOTTIME unreadable")
	}
	dnsDir := filepath.Join(*state, "dns")
	if err := os.Mkdir(dnsDir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	resolvers, err := dnsrun.New(cfg.Dnsmasq, dnsDir, func(s string) { logger.Print(s) })
	if err != nil {
		return err
	}
	host, err := newRadioHost(cfg.Radios, func(s string) { logger.Print(s) })
	if err != nil {
		return err
	}
	d, err := open(cfg, *state, deps{
		DNS:     resolvers,
		MDNS:    mdns.Serve,
		Wake:    func(ctx context.Context, r *wol.Relay) error { return r.Serve(ctx) },
		Boot:    traffic.BootID,
		Offload: offload.Off,
		Served:  served,
		Elapsed: bootTime,
		Fire:    load.Loader{Bin: cfg.Nft},
		AP:      newPusher(cfg.Layout.APMgmt),
		Light:   newLight(logger, host, cfg.Radios.Bulb),
		Radio:   host,
		Logf:    func(s string) { logger.Print(s) },
		Listen:  true,
	})
	if err != nil {
		return err
	}
	defer d.Close()
	st, err := startStacks(cfg.Radios, host, func(s string) { logger.Print(s) }, confineStart)
	if err != nil {
		return err
	}
	defer st.close()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	// A channel listener that stops for anything but a temporary error
	// (ServeChannel retries those) stops the daemon, so the service
	// manager restarts it rather than leave the channel down (#4755 item 5).
	chDown := make(chan error, 1)
	if d.ch != nil {
		ln, err := net.Listen("tcp", cfg.Channel.String())
		if err != nil {
			return err
		}
		defer ln.Close()
		go func() { chDown <- d.ServeChannel(ln) }()
	} else {
		logger.Print("channel: " + errNoCore.Error())
	}
	go func() {
		if err := d.ServeWake(ctx); err != nil && ctx.Err() == nil {
			logger.Print("wake: relay stopped: " + err.Error())
		}
	}()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-chDown:
			return fmt.Errorf("channel listener stopped: %w", err)
		case err := <-d.freshStop:
			// The fresh byte-cap day is saved: the service manager starts
			// the daemon again, which reads it as any saved day (ENF-l-19).
			return err
		case <-t.C:
		case <-d.changed:
		}
		d.Tick(ctx)
	}
}

// provisionFiles is first boot: the case code from caseFile and the setup
// network's password from setupFile. The password is checked before
// anything is written, so a refused one leaves the state directory as it
// was and a corrected re-run can provision it (ENF-l-ap-4).
func provisionFiles(state, caseFile, setupFile string) error {
	b, err := os.ReadFile(caseFile)
	if err != nil {
		return err
	}
	if setupFile == "" {
		return errors.New("-provision needs -ap-setup")
	}
	sb, err := os.ReadFile(setupFile)
	if err != nil {
		return err
	}
	setup := strings.TrimSpace(string(sb))
	if err := checkSetup(setup); err != nil {
		return err
	}
	if err := provisionState(state, strings.TrimSpace(string(b))); err != nil {
		return err
	}
	return provisionAP(fileStore{path: filepath.Join(state, fileAPKeys)}, setup)
}
