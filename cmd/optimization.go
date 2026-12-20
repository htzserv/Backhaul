package cmd

import (
	"runtime"
	"syscall"
)

func ApplyTCPTuning() {
	if runtime.GOOS != "linux" {
		logger.Info("Non-Linux system detected, skipping TCP optimizations.")
		return
	}

	logger.Info("Applying safe file descriptor limits for Linux (kernel TCP sysctls left untouched)...")

	var rLimit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rLimit); err == nil {
		if rLimit.Max < 1048576 {
			rLimit.Max = 1048576
		}
		rLimit.Cur = rLimit.Max
		if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &rLimit); err != nil {
			logger.Debugf("Skipped setting Rlimit: %v", err)
		}
	}
}
