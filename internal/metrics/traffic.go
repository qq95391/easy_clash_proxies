package metrics

import "sync/atomic"

// Process-wide byte counters used by the management panel traffic chart. They
// replace the optional Clash API traffic stream that was previously exposed by
// the kernel.
var (
	trafficUpload   atomic.Uint64
	trafficDownload atomic.Uint64
)

// AddUploadBytes records bytes sent from clients towards upstream nodes.
func AddUploadBytes(n int64) {
	if n > 0 {
		trafficUpload.Add(uint64(n))
	}
}

// AddDownloadBytes records bytes received from upstream nodes towards clients.
func AddDownloadBytes(n int64) {
	if n > 0 {
		trafficDownload.Add(uint64(n))
	}
}

// TrafficSnapshot returns cumulative upload/download byte totals.
func TrafficSnapshot() (upload, download uint64) {
	return trafficUpload.Load(), trafficDownload.Load()
}
