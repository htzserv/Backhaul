package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/musix/backhaul/cmd"
	"github.com/musix/backhaul/internal/utils"
)

var (
	logger     = utils.NewLogger("info")
	configPath *string
	runMu      sync.Mutex
	runCtx     context.Context
	runCancel  context.CancelFunc
)

// Define the version of the application
const version = "v1.3.4"

func main() {
	configPath = flag.String("c", "", "path to the configuration file (TOML format)")
	showVersion := flag.Bool("v", false, "print the version and exit")
	checkOnly := flag.Bool("check", false, "validate configuration file and exit")

	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		os.Exit(0)
	}

	if *configPath == "" {
		logger.Fatalf("Usage: %s -c /path/to/config.toml", flag.CommandLine.Name())
	}

	if err := cmd.ValidateConfig(*configPath); err != nil {
		logger.Fatalf("invalid configuration: %v", err)
	}
	if *checkOnly {
		fmt.Println("configuration OK")
		os.Exit(0)
	}

	appCtx, appCancel := context.WithCancel(context.Background())
	defer appCancel()

	runMu.Lock()
	runCtx, runCancel = context.WithCancel(appCtx)
	curCtx := runCtx
	runMu.Unlock()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	hupChan := make(chan os.Signal, 1)
	signal.Notify(hupChan, syscall.SIGHUP)

	go cmd.Run(*configPath, curCtx)
	go hotReload(appCtx, hupChan)

	<-sigChan
	logger.Info("received shutdown signal, stopping...")

	runMu.Lock()
	if runCancel != nil {
		runCancel()
	}
	runMu.Unlock()
	appCancel()

	time.Sleep(1 * time.Second)
}

func triggerReload(appCtx context.Context, reason string) {
	if err := cmd.ValidateConfig(*configPath); err != nil {
		logger.Errorf("Config reload (%s) rejected — keeping active tunnel running: %v", reason, err)
		return
	}
	logger.Infof("Config validated (%s), reloading application...", reason)
	runMu.Lock()
	if runCancel != nil {
		runCancel()
	}
	runMu.Unlock()

	select {
	case <-appCtx.Done():
		return
	case <-time.After(1500 * time.Millisecond):
	}

	runMu.Lock()
	runCtx, runCancel = context.WithCancel(appCtx)
	newCtx := runCtx
	runMu.Unlock()

	go cmd.Run(*configPath, newCtx)
}

func hotReload(appCtx context.Context, hupChan <-chan os.Signal) {
	lastModTime, err := getLastModTime(*configPath)
	if err != nil {
		logger.Warnf("file stat failed (mtime watch disabled, SIGHUP still active): %v", err)
	}

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-appCtx.Done():
			return
		case <-hupChan:
			if mt, serr := getLastModTime(*configPath); serr == nil {
				lastModTime = mt
			}
			triggerReload(appCtx, "SIGHUP")
		case <-ticker.C:
			if lastModTime.IsZero() {
				continue
			}
			modTime, err := getLastModTime(*configPath)
			if err != nil {
				logger.Errorf("Error checking file modification time: %v", err)
				continue
			}
			if modTime.After(lastModTime) {
				lastModTime = modTime
				triggerReload(appCtx, "file changed")
			}
		}
	}
}

func getLastModTime(file string) (time.Time, error) {
	absPath, _ := filepath.Abs(file)
	fileInfo, err := os.Stat(absPath)
	if err != nil {
		return time.Time{}, err
	}
	return fileInfo.ModTime(), nil
}
