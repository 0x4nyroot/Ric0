package main

import (
	"log"
	"net/http"
	"net/http/pprof"
	"os"
)

// IsProfilingEnabled checks whether profiling is requested via RICO_ENABLE_PROFILING env var.
func IsProfilingEnabled() bool {
	val := os.Getenv("RICO_ENABLE_PROFILING")
	return val == "true" || val == "1"
}

// RegisterProfilingRoutes mounts net/http/pprof profiling endpoints onto the provided ServeMux
// if enabled via RICO_ENABLE_PROFILING=true.
func RegisterProfilingRoutes(mux *http.ServeMux) {
	if !IsProfilingEnabled() {
		return
	}
	log.Println("[INFO] Go runtime profiling enabled under /debug/pprof/ (RICO_ENABLE_PROFILING=true)")
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	mux.Handle("/debug/pprof/goroutine", pprof.Handler("goroutine"))
	mux.Handle("/debug/pprof/heap", pprof.Handler("heap"))
	mux.Handle("/debug/pprof/threadcreate", pprof.Handler("threadcreate"))
	mux.Handle("/debug/pprof/block", pprof.Handler("block"))
	mux.Handle("/debug/pprof/mutex", pprof.Handler("mutex"))
	mux.Handle("/debug/pprof/allocs", pprof.Handler("allocs"))
}
