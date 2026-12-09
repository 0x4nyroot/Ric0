package mcp

import (
	"context"
	"fmt"
	"strings"

	"github.com/rric00/control-plane/internal/webprobe"
)

type discoveredEndpoint = webprobe.DiscoveredEndpoint
type discoveryOptions = webprobe.DiscoveryOptions

func parseDiscoveryOptions(args map[string]any) (discoveryOptions, error) {
	opts := discoveryOptions{
		TargetHost:   strings.TrimSpace(strArg(args, "target_host")),
		TargetPort:   80,
		MaxEndpoints: 100,
		TimeoutSec:   10,
	}
	if opts.TargetHost == "" {
		opts.TargetHost = "127.0.0.1"
	}

	if port, ok, err := parsePortArg(args["target_port"]); err != nil {
		return opts, err
	} else if ok {
		opts.TargetPort = port
	}

	if rawTLS, ok := args["use_tls"]; ok && rawTLS != nil {
		b, isBool := rawTLS.(bool)
		if !isBool {
			return opts, fmt.Errorf("use_tls must be a boolean")
		}
		opts.UseTLS = b
	} else if opts.TargetPort == 443 || opts.TargetPort == 8443 {
		opts.UseTLS = true
	}

	if rawStrict, ok := args["strict_tls"]; ok && rawStrict != nil {
		b, isBool := rawStrict.(bool)
		if !isBool {
			return opts, fmt.Errorf("strict_tls must be a boolean")
		}
		opts.StrictTLS = b
	}
	opts.CACertPEM = strArg(args, "ca_cert_pem")

	if rawOA := strings.TrimSpace(strArg(args, "openapi_path")); rawOA != "" {
		if hasHTTPControlOrSpace(rawOA) {
			return opts, fmt.Errorf("openapi_path contains invalid control or whitespace characters")
		}
		if !strings.HasPrefix(rawOA, "/") {
			rawOA = "/" + rawOA
		}
		opts.OpenAPIPath = rawOA
	}

	if tok := strings.TrimSpace(strArg(args, "auth_token")); tok != "" {
		if hasHTTPControlOrSpace(tok) {
			return opts, fmt.Errorf("auth_token contains invalid control or whitespace characters")
		}
		opts.AuthToken = tok
	}
	if ah := strings.TrimSpace(strArg(args, "auth_header")); ah != "" {
		if hasCRLFOrCtrl(ah) || !strings.Contains(ah, ":") {
			return opts, fmt.Errorf("auth_header must be 'Header-Name: value' without CR/LF characters")
		}
		opts.AuthHeader = ah
	}
	if ck := strings.TrimSpace(strArg(args, "cookie")); ck != "" {
		if hasCRLFOrCtrl(ck) {
			return opts, fmt.Errorf("cookie contains invalid CR/LF or control characters")
		}
		opts.Cookie = ck
	}

	if m, ok := args["max_endpoints"].(float64); ok && m > 0 {
		opts.MaxEndpoints = int(m)
		if opts.MaxEndpoints > webprobe.MaxDiscoveredRoutes {
			opts.MaxEndpoints = webprobe.MaxDiscoveredRoutes
		}
	}
	opts.TimeoutSec = parseTimeoutArg(args["timeout_seconds"], 10)
	if err := webprobe.ValidateDiscoveryOptions(&opts); err != nil {
		return opts, err
	}
	return opts, nil
}

func classifyAndRecommendProbes(route string) (string, []string) {
	return webprobe.ClassifyAndRecommendProbes(route)
}

func discoverTargetEndpoints(ctx context.Context, opts discoveryOptions) (map[string]any, []discoveredEndpoint, error) {
	return webprobe.DiscoverTargetEndpoints(ctx, opts)
}

func handleDiscoverEndpoints(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	useCluster, modeErr := shouldRouteToCluster(s, args)
	if modeErr != nil {
		return errorResult(fmt.Sprintf("discover_endpoints: %v", modeErr)), nil
	}
	if p := PrincipalFromContext(ctx); p != nil {
		if _, wsErr := p.ValidateWorkspace(strArg(args, "workspace_id")); wsErr != nil {
			return errorResult(wsErr.Error()), nil
		}
		if _, zErr := p.ResolveExecutionZone(strArg(args, "zone")); zErr != nil {
			return errorResult(zErr.Error()), nil
		}
		if sid := strArg(args, "scope_id"); sid != "" {
			if _, sErr := p.ValidateScope(sid); sErr != nil {
				return errorResult(sErr.Error()), nil
			}
		}
	}

	opts, err := parseDiscoveryOptions(args)
	if err != nil {
		return errorResult(fmt.Sprintf("discover_endpoints: %v", err)), nil
	}

	tokenStr := strArg(args, "scope_token")
	if !useCluster || tokenStr != "" {
		if err := verifyScopeAuthorization(ctx, s, opts.TargetHost, tokenStr); err != nil {
			return errorResult(err.Error()), nil
		}
	}

	if useCluster {
		summary, _, cErr := s.discoverEndpointsViaCluster(ctx, opts, args)
		if cErr != nil {
			return errorResult(fmt.Sprintf("discover_endpoints: %v", cErr)), nil
		}
		return jsonResult(summary), nil
	}

	summary, _, dErr := discoverTargetEndpoints(ctx, opts)
	if dErr != nil {
		return errorResult(fmt.Sprintf("discover_endpoints: %v", dErr)), nil
	}
	summary["execution_mode"] = "local"
	return jsonResult(summary), nil
}
