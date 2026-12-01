//go:build linux

package main

import (
	_ "embed"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/maozdemir/GKI-Tether-Shield/internal/cli"
	"github.com/maozdemir/GKI-Tether-Shield/internal/config"
	"github.com/maozdemir/GKI-Tether-Shield/internal/dnsproxy"
	"github.com/maozdemir/GKI-Tether-Shield/internal/logging"
	"github.com/maozdemir/GKI-Tether-Shield/internal/module"
	"github.com/maozdemir/GKI-Tether-Shield/internal/nfqueue"
	"github.com/maozdemir/GKI-Tether-Shield/internal/sqm"
	"github.com/maozdemir/GKI-Tether-Shield/internal/ttlengine"
	"github.com/maozdemir/GKI-Tether-Shield/internal/web"
)

//go:embed index.html
var webUIHTML []byte

// Set at build time from module.prop by scripts/build.sh
// (-X main.moduleVersion=... -X main.moduleVersionCode=...).
var (
	moduleVersion     = "dev"
	moduleVersionCode = "0"
)

// versionCode returns the numeric module version code (0 for dev builds).
func versionCode() int {
	code, err := strconv.Atoi(moduleVersionCode)
	if err != nil {
		return 0
	}
	return code
}

func main() {
	if code, handled := cli.Run(os.Args[1:], cli.LocalAPIBase(), os.Stdout, os.Stderr); handled {
		os.Exit(code)
	}

	_ = syscall.Setpriority(syscall.PRIO_PROCESS, 0, -20)

	logging.Init()
	dnsproxy.ConfigureAndroidCertDirs()
	config.Set(config.LoadFile(module.ConfigPath(), config.Default))
	startCfg := config.Snapshot()

	// Start embedded DoH DNS Interceptor
	dnsproxy.Start()

	// Start embedded HTTP WebUI Config Server
	web.Start(web.Info{Page: webUIHTML, Version: moduleVersion, VersionCode: versionCode()})

	logging.Logf("Starting %s (WebUI: %d, DoH DNS: %d, Target TTL: %d, TCP Split: %v)",
		moduleVersion, config.WebPort, config.DNSPort, startCfg.TargetTTL, startCfg.TcpSplit)

	raw := nfqueue.OpenRawSockets()
	defer raw.Close()

	queues, err := nfqueue.OpenQueues(startCfg.QueueNum, config.NumQueues)
	if err != nil {
		logging.Logf("NFQUEUE setup failed: %v", err)
		os.Exit(1)
	}
	logging.Logf("NFQUEUE initialized on queues %d-%d", startCfg.QueueNum, startCfg.QueueNum+config.NumQueues-1)
	ttlengine.Default.Start(*startCfg)
	sqm.Default.Start(*startCfg)

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for sig := range sigs {
			if sig == syscall.SIGHUP {
				// service.sh sends SIGHUP when config.conf changed on disk.
				reloadConfig()
				continue
			}
			sqm.Default.Shutdown()
			ttlengine.Default.Shutdown()
			nfqueue.CloseQueues(queues)
			os.Exit(0)
		}
	}()

	errs := make(chan error, len(queues))
	for _, q := range queues {
		go func(q *nfqueue.Worker) { errs <- q.Run(raw) }(q)
	}
	// Any queue dying means its share of traffic bypasses TTL fixing, so exit
	// and let the service.sh watchdog restart the daemon with all queues bound.
	logging.Logf("exiting: %v", <-errs)
	nfqueue.CloseQueues(queues)
	os.Exit(1)
}

// reloadConfig re-reads config.conf (on SIGHUP, e.g. after a manual edit).
// QueueNum cannot change while queues are bound, so the running value stays.
func reloadConfig() {
	config.WriteMu.Lock()
	defer config.WriteMu.Unlock()
	running := config.Snapshot().QueueNum
	next := config.LoadFile(module.ConfigPath(), config.Default)
	next.QueueNum = running
	config.Set(next)
	ttlengine.Default.Apply(next)
	sqm.Default.Apply(next)
}
