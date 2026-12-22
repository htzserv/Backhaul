package cmd

import (
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
)

func ApplyTCPTuning() {
	configureMemoryLimits()

	if runtime.GOOS != "linux" {
		logger.Info("Non-Linux system detected, skipping TCP optimizations.")
		return
	}

	logger.Info("Applying safe file descriptor limits for Linux (kernel TCP sysctls left untouched)...")

	var rLimit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rLimit); err == nil {
		origMax := rLimit.Max
		target := uint64(1048576)
		if origMax > target {
			target = origMax
		}
		rLimit.Cur = target
		rLimit.Max = target
		if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &rLimit); err != nil {
			// Non-root fallback: raise soft limit up to existing hard limit.
			if origMax > 0 {
				rLimit.Cur = origMax
				rLimit.Max = origMax
				if err2 := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &rLimit); err2 != nil {
					logger.Debugf("Skipped setting Rlimit: %v (fallback: %v)", err, err2)
				}
			} else {
				logger.Debugf("Skipped setting Rlimit: %v", err)
			}
		}
	}
}

// configureMemoryLimits sets a safe Go soft memory limit when GOMEMLIMIT is not
// already provided by the environment, preventing 2x GC heap spikes from triggering
// Linux OOM kills on low-RAM relay servers.
func configureMemoryLimits() {
	if os.Getenv("GOMEMLIMIT") != "" || runtime.GOOS != "linux" {
		return
	}
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return
	}
	var totalKB int64
	for _, ln := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(ln, "MemTotal:") {
			f := strings.Fields(ln)
			if len(f) >= 2 {
				totalKB, _ = strconv.ParseInt(f[1], 10, 64)
			}
			break
		}
	}
	if totalKB <= 0 {
		return
	}
	// Cap soft limit to 70% of host RAM, clamped to [128 MiB, 2 GiB].
	limitBytes := (totalKB * 1024 * 70) / 100
	const minLimit = 128 << 20
	const maxLimit = 2 << 30
	if limitBytes < minLimit {
		limitBytes = minLimit
	} else if limitBytes > maxLimit {
		limitBytes = maxLimit
	}
	debug.SetMemoryLimit(limitBytes)
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(75)
	}
}
