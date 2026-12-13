package webprobe

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"strings"
)

// RenderAutonomousScanHTML generates a self-contained Executive & Technical HTML security report
// with CVSS v4.0 severity charts, redacted HTTP/cURL PoCs, and Merkle/SHA-256 attestation metadata.
func RenderAutonomousScanHTML(rep *AutonomousScanReport, merkleDigest string) ([]byte, error) {
	if rep == nil {
		return nil, fmt.Errorf("nil scan report")
	}
	rawJSON, _ := json.Marshal(rep)
	sum := sha256.Sum256(rawJSON)
	reportDigest := hex.EncodeToString(sum[:])
	if strings.TrimSpace(merkleDigest) == "" {
		merkleDigest = reportDigest
	}

	type sevRow struct {
		Label string
		Count int
		Pct   int
		Color string
	}
	total := rep.FindingsCount
	if total == 0 {
		total = 1
	}
	order := []struct {
		key, color string
	}{
		{"critical", "#ef4444"},
		{"high", "#f97316"},
		{"medium", "#eab308"},
		{"low", "#38bdf8"},
		{"info", "#94a3b8"},
	}
	var bars []sevRow
	for _, o := range order {
		c := rep.SeverityCounts[o.key]
		pct := (c * 100) / total
		if c > 0 && pct < 6 {
			pct = 6
		}
		bars = append(bars, sevRow{
			Label: strings.ToUpper(o.key),
			Count: c,
			Pct:   pct,
			Color: o.color,
		})
	}

	data := struct {
		Report       *AutonomousScanReport
		Bars         []sevRow
		ReportSHA256 string
		MerkleDigest string
	}{
		Report:       rep,
		Bars:         bars,
		ReportSHA256: reportDigest,
		MerkleDigest: merkleDigest,
	}

	tmpl, err := template.New("ric0_html_report").Parse(autonomousHTMLTemplate)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

const autonomousHTMLTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Ric0 Executive Security Validation Report — {{.Report.TargetHost}}:{{.Report.TargetPort}}</title>
<style>
  :root { --bg:#0b1020; --panel:#131b33; --border:#253152; --text:#e2e8f0; --muted:#94a3b8; --accent:#a855f7; --teal:#2dd4bf; }
  * { box-sizing:border-box; }
  body { margin:0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }
  .wrap { max-width:1160px; margin:0 auto; padding:28px 20px 60px; }
  .hdr { background:linear-gradient(135deg,#171f3b,#22193d); border:1px solid var(--border); border-radius:14px; padding:24px; margin-bottom:20px; }
  .badge { display:inline-block; padding:4px 10px; border-radius:999px; font-size:12px; font-weight:700; letter-spacing:.04em; background:rgba(45,212,191,.14); color:var(--teal); border:1px solid rgba(45,212,191,.35); }
  h1 { margin:10px 0 6px; font-size:24px; }
  h2 { font-size:18px; margin:24px 0 12px; color:#f8fafc; }
  .meta { display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:12px; margin-top:16px; }
  .card { background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:16px; }
  .k { font-size:12px; color:var(--muted); text-transform:uppercase; letter-spacing:.05em; }
  .v { font-size:20px; font-weight:700; margin-top:4px; word-break:break-all; }
  .mono { font-family:ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:12px; }
  .bar-row { display:flex; align-items:center; gap:12px; margin:8px 0; }
  .bar-lbl { width:90px; font-size:12px; font-weight:700; }
  .bar-track { flex:1; height:14px; background:#090d1a; border-radius:999px; overflow:hidden; border:1px solid var(--border); }
  .bar-fill { height:100%; border-radius:999px; }
  .finding { background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:18px; margin-bottom:14px; }
  .f-top { display:flex; justify-content:space-between; align-items:flex-start; gap:12px; flex-wrap:wrap; }
  .sev { padding:3px 9px; border-radius:6px; font-size:11px; font-weight:800; text-transform:uppercase; }
  .sev-critical { background:rgba(239,68,68,.2); color:#fca5a5; }
  .sev-high { background:rgba(249,115,22,.2); color:#fdba74; }
  .sev-medium { background:rgba(234,179,8,.2); color:#fde047; }
  .sev-low { background:rgba(56,189,248,.2); color:#7dd3fc; }
  .sev-info { background:rgba(148,163,184,.2); color:#cbd5e1; }
  pre { background:#070b16; border:1px solid var(--border); border-radius:8px; padding:12px; overflow-x:auto; color:#cbd5e1; font-size:12px; }
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <span class="badge">RIC0 ATTESTED VALIDATION REPORT</span>
    <h1>Executive &amp; Technical Security Report — {{.Report.TargetHost}}:{{.Report.TargetPort}}</h1>
    <div class="mono" style="color:#94a3b8;">
      Profile: {{.Report.ScanProfile}} | Verdict: <strong>{{.Report.OverallVerdict}}</strong> | Generated: {{.Report.GeneratedAt}} | Duration: {{.Report.DurationMs}}ms
    </div>
    <div class="meta">
      <div class="card"><div class="k">Confirmed Findings</div><div class="v">{{.Report.FindingsCount}}</div></div>
      <div class="card"><div class="k">Attack Surface Endpoints</div><div class="v">{{.Report.DiscoveredEndpoints}}</div></div>
      <div class="card"><div class="k">Report SHA-256</div><div class="v mono">{{.ReportSHA256}}</div></div>
      <div class="card"><div class="k">Merkle Digest</div><div class="v mono">{{.MerkleDigest}}</div></div>
    </div>
  </div>

  <div class="card">
    <h2 style="margin-top:0;">CVSS v4.0 Severity Distribution</h2>
    {{range .Bars}}
    <div class="bar-row">
      <div class="bar-lbl">{{.Label}} ({{.Count}})</div>
      <div class="bar-track"><div class="bar-fill" style="width:{{.Pct}}%; background:{{.Color}};"></div></div>
    </div>
    {{end}}
  </div>

  <h2>Confirmed Findings ({{.Report.FindingsCount}})</h2>
  {{if eq .Report.FindingsCount 0}}
  <div class="card">No confirmed vulnerabilities detected in this validation run.</div>
  {{end}}
  {{range .Report.Findings}}
  <div class="finding">
    <div class="f-top">
      <div>
        <span class="sev sev-{{.Severity}}">{{.Severity}}</span>
        <strong style="margin-left:8px;">{{.Title}}</strong>
      </div>
      <div class="mono" style="color:#94a3b8;">{{.CWE}} {{if gt .CVSSv4Score 0.0}}| CVSS v4 {{printf "%.1f" .CVSSv4Score}}{{end}} | {{.Source}}</div>
    </div>
    <div class="mono" style="margin-top:8px; color:#2dd4bf;">{{.Method}} {{.URL}} {{if .Param}}(param={{.Param}}){{end}}</div>
    {{if .Evidence}}<p><strong>Evidence:</strong> {{.Evidence}}</p>{{end}}
    {{if .ExtractedData}}<p><strong>Proof Data:</strong> <code>{{.ExtractedData}}</code></p>{{end}}
    {{if .Remediation}}<p><strong>Remediation:</strong> {{.Remediation}}</p>{{end}}
    {{if .CurlPoC}}<pre>{{.CurlPoC}}</pre>{{end}}
  </div>
  {{end}}
</div>
</body>
</html>
`
