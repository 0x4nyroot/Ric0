package webprobe

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestExecuteActiveFuzzAudit_SQLiBooleanAndXSSAndSSTIAndRedirect(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "'") && !strings.Contains(q, "AND") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"pq: syntax error at or near \"'\""}`))
			return
		}
		if strings.Contains(q, "' AND '1'='2") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"items":[]}`))
			return
		}
		if strings.Contains(q, "1337*7") {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html>Result: 9359</html>`))
			return
		}
		if strings.Contains(q, "ricoXss") {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<html>Search: ` + q + `</html>`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"id":1,"name":"widget-alpha"},{"id":2,"name":"widget-beta"}]}`))
	})
	mux.HandleFunc("/redir", func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if strings.HasPrefix(next, "http") || strings.HasPrefix(next, "//") {
			http.Redirect(w, r, next, http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/json-safe", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write([]byte(`{"echo":` + strconv.Quote(q) + `}`))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	host, portStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portStr)

	rep, err := ExecuteActiveFuzzAudit(context.Background(), ActiveFuzzOptions{
		TargetHost:    host,
		TargetPort:    port,
		Path:          "/search",
		ParamLocation: "query",
		ParamName:     "q",
		BaselineValue: "widget",
		Vectors:       []string{"sqli_diff", "xss_reflection", "ssti_eval"},
	})
	if err != nil {
		t.Fatalf("ExecuteActiveFuzzAudit failed: %v", err)
	}
	if rep.OverallVerdict != "DIFFERENTIAL_VULNERABILITIES_CONFIRMED" || rep.FindingsCount < 3 {
		t.Fatalf("expected SQLi+XSS+SSTI findings, got verdict=%s count=%d findings=%+v",
			rep.OverallVerdict, rep.FindingsCount, rep.Findings)
	}

	// Open redirect detection
	rRep, err := ExecuteActiveFuzzAudit(context.Background(), ActiveFuzzOptions{
		TargetHost:    host,
		TargetPort:    port,
		Path:          "/redir",
		ParamLocation: "query",
		ParamName:     "next",
		BaselineValue: "/home",
		Vectors:       []string{"open_redirect"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rRep.FindingsCount != 1 || rRep.Findings[0].Verdict != "OPEN_REDIRECT_CONFIRMED" {
		t.Fatalf("expected OPEN_REDIRECT_CONFIRMED, got %+v", rRep.Findings)
	}

	// JSON endpoint with nosniff must NOT false-positive on XSS reflection
	safeRep, err := ExecuteActiveFuzzAudit(context.Background(), ActiveFuzzOptions{
		TargetHost:    host,
		TargetPort:    port,
		Path:          "/json-safe",
		ParamLocation: "query",
		ParamName:     "q",
		BaselineValue: "hello",
		Vectors:       []string{"xss_reflection", "ssti_eval"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if safeRep.FindingsCount != 0 || safeRep.OverallVerdict != "CONTROLS_VERIFIED_SAFE" {
		t.Fatalf("expected CONTROLS_VERIFIED_SAFE for JSON API, got %+v", safeRep)
	}
}
