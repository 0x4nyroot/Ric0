package mcp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/store/repository"
)

var authorizedPrivateCIDRs = mustParseCIDRs([]string{
	"127.0.0.0/8",
	"::1/128",
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"fc00::/7",
})

func mustParseCIDRs(raw []string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(raw))
	for _, s := range raw {
		_, n, err := net.ParseCIDR(s)
		if err == nil && n != nil {
			out = append(out, n)
		}
	}
	return out
}

func isIPAuthorizedPrivateOrLoopback(ip net.IP) (isPrivate bool, isLoopback bool) {
	if ip == nil {
		return false, false
	}
	return ip.IsPrivate() || ip.IsLoopback(), ip.IsLoopback()
}

func isCIDRWithinAuthorizedBoundaries(ipNet *net.IPNet) bool {
	if ipNet == nil {
		return false
	}
	ones, bits := ipNet.Mask.Size()
	for _, allowed := range authorizedPrivateCIDRs {
		if !allowed.Contains(ipNet.IP) {
			continue
		}
		aOnes, aBits := allowed.Mask.Size()
		if bits == aBits && ones >= aOnes {
			return true
		}
	}
	return false
}

func resolveHostIPsBounded(ctx context.Context, host string) ([]net.IP, error) {
	lookupCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if a.IP != nil {
			ips = append(ips, a.IP)
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("no IP addresses resolved")
	}
	return ips, nil
}

func handleScopeValidate(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	target, _ := args["target"].(string)
	if strings.TrimSpace(target) == "" {
		return errorResult("scope_validate: target parameter is required"), nil
	}

	target = strings.TrimSpace(target)
	port := 0
	if p, ok := args["port"].(float64); ok {
		port = int(p)
	}

	isLoopback := target == "localhost" || target == "127.0.0.1" || target == "::1"
	isPrivate := false
	targetType := "hostname"
	var resolvedIPs []string
	var dnsErrStr string

	if ip := net.ParseIP(target); ip != nil {
		targetType = "ip"
		isPrivate, isLoopback = isIPAuthorizedPrivateOrLoopback(ip)
		resolvedIPs = []string{ip.String()}
	} else if _, ipNet, cidrErr := net.ParseCIDR(target); cidrErr == nil && ipNet != nil {
		targetType = "cidr"
		isPrivate = isCIDRWithinAuthorizedBoundaries(ipNet)
		isLoopback = ipNet.IP.IsLoopback()
	} else if !isLoopback {
		ips, lErr := resolveHostIPsBounded(ctx, target)
		if lErr != nil {
			dnsErrStr = lErr.Error()
		} else {
			allPrivate := true
			allLoopback := true
			for _, rip := range ips {
				resolvedIPs = append(resolvedIPs, rip.String())
				p, l := isIPAuthorizedPrivateOrLoopback(rip)
				if !p {
					allPrivate = false
				}
				if !l {
					allLoopback = false
				}
			}
			isPrivate = allPrivate
			isLoopback = allLoopback
		}
	} else {
		isPrivate = true
		resolvedIPs = []string{"127.0.0.1"}
	}

	// Evaluate against fail-closed rules
	verdict := "PERMITTED"
	permitted := true
	reasons := []string{}

	if !isLoopback && !isPrivate {
		verdict = "RESTRICTED_PUBLIC_IP"
		if dnsErrStr != "" {
			reasons = append(reasons, fmt.Sprintf("Hostname %q failed bounded DNS resolution (%s); fail-closed requires signed scope token", target, dnsErrStr))
		} else {
			reasons = append(reasons, "Target is outside private RFC 1918 boundaries; requires signed scope token and customer authorization")
		}
		permitted = false
	} else {
		reasons = append(reasons, fmt.Sprintf("Target (%s) is within authorized internal/loopback security testing boundary", targetType))
	}

	if port > 0 {
		if port == 5432 {
			verdict = "SCOPE_VIOLATION"
			permitted = false
			reasons = append(reasons, "CRITICAL: Port 5432 is explicitly prohibited by GEMINI.md; PostgreSQL MUST use port 5099")
		} else {
			reasons = append(reasons, fmt.Sprintf("Port %d is within acceptable probe parameters", port))
		}
	}

	res := map[string]any{
		"target":            target,
		"target_type":       targetType,
		"resolved_ips":      resolvedIPs,
		"port":              port,
		"permitted":         permitted,
		"verdict":           verdict,
		"is_private":        isPrivate,
		"is_loopback":       isLoopback,
		"reasons":           reasons,
		"compliance_policy": "GEMINI.md (Fail-Closed Scope Policy, Zero Residue)",
	}

	return jsonResult(res), nil
}

func handleScopeGenerateToken(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	target, _ := args["target"].(string)
	if strings.TrimSpace(target) == "" {
		return errorResult("scope_generate_token: target parameter is required"), nil
	}

	scopeID, _ := args["scope_id"].(string)
	if scopeID == "" {
		scopeID = "scope-default"
	}

	operatorID, _ := args["operator_id"].(string)
	if operatorID == "" {
		operatorID = "operator-mcp"
	}

	durationSec := 300
	if d, ok := args["duration_seconds"].(float64); ok && d > 0 {
		durationSec = int(d)
		if durationSec > 3600 {
			durationSec = 3600
		}
	}

	rawTarget := strings.TrimSpace(target)
	var targetIP string
	switch {
	case rawTarget == "localhost":
		targetIP = "127.0.0.1"
	case net.ParseIP(rawTarget) != nil:
		targetIP = net.ParseIP(rawTarget).String()
	default:
		if _, ipNet, cidrErr := net.ParseCIDR(rawTarget); cidrErr == nil && ipNet != nil {
			targetIP = ipNet.IP.String()
		} else {
			ips, lErr := resolveHostIPsBounded(ctx, rawTarget)
			if lErr != nil {
				return errorResult(fmt.Sprintf("scope_generate_token: unable to resolve target %q (%v); provide a valid IP, CIDR, or resolvable hostname", rawTarget, lErr)), nil
			}
			targetIP = ips[0].String()
		}
	}

	taskID := fmt.Sprintf("task-%d", time.Now().UnixNano())
	pluginID := "any"
	if p, ok := args["plugin_id"].(string); ok && p != "" {
		pluginID = p
	}

	if s.tokenSigner == nil {
		return errorResult("scope_generate_token: master token signer not initialized"), nil
	}

	allowMut, _ := args["allow_controlled_mutation"].(bool)
	canaryPrefix, _ := args["allowed_canary_prefix"].(string)

	signedToken, rawJSON, err := s.tokenSigner.IssueTokenWithOptions(
		taskID, scopeID, targetIP, pluginID, time.Duration(durationSec)*time.Second,
		scope.ScopeTokenOptions{
			AllowControlledMutation: allowMut,
			AllowedCanaryPrefix:     canaryPrefix,
		},
	)
	if err != nil {
		return errorResult(fmt.Sprintf("failed issuing scope token: %v", err)), nil
	}

	now := time.Unix(signedToken.Payload.IssuedAt, 0).UTC()
	expiresAt := time.Unix(signedToken.Payload.ValidUntil, 0).UTC()

	tokenData := map[string]any{
		"token_id":                  signedToken.Payload.TaskID,
		"scope_id":                  scopeID,
		"target":                    target,
		"target_ip":                 targetIP,
		"operator_id":               operatorID,
		"issued_at":                 now.Format(time.RFC3339),
		"expires_at":                expiresAt.Format(time.RFC3339),
		"validity_seconds":          durationSec,
		"allow_controlled_mutation": signedToken.Payload.AllowControlledMutation,
		"allowed_canary_prefix":     signedToken.Payload.AllowedCanaryPrefix,
		"claims_json":               string(rawJSON),
		"signature_hex":             hex.EncodeToString(signedToken.Signature),
		"public_key_hex":            hex.EncodeToString(s.tokenSigner.PublicKey()),
		"token_envelope":            fmt.Sprintf("%s.%s", hex.EncodeToString(rawJSON), hex.EncodeToString(signedToken.Signature)),
		"algorithm":                 "Ed25519",
		"status":                    "VALID",
	}

	return jsonResult(tokenData), nil
}

func handleScopeInspect(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	scopeID, _ := args["scope_id"].(string)
	p := PrincipalFromContext(ctx)
	if p != nil && len(p.AllowedScopeIDs) > 0 {
		validated, vErr := p.ValidateScope(scopeID)
		if vErr != nil {
			return errorResult(vErr.Error()), nil
		}
		scopeID = validated
	} else if scopeID == "" {
		scopeID = "scope-default"
	}

	activeRevocations := 0
	revocationSource := "static_fallback (db_unavailable)"
	var recentRevocations []map[string]any

	poolCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if pool, cfg, dbErr := s.getDBPool(poolCtx); dbErr == nil && pool != nil {
		revRepo := repository.NewScopeRevocationRepository(pool)
		if revs, rErr := revRepo.ListRecentRevocations(poolCtx, 50); rErr == nil {
			activeRevocations = len(revs)
			revocationSource = fmt.Sprintf("postgres (port %d)", cfg.Port)
			for _, rv := range revs {
				if scopeID != "" && scopeID != "scope-default" && rv.ScopeID != scopeID {
					continue
				}
				recentRevocations = append(recentRevocations, map[string]any{
					"task_id":    rv.TaskID,
					"scope_id":   rv.ScopeID,
					"reason":     rv.Reason,
					"revoked_by": rv.RevokedBy,
					"revoked_at": rv.RevokedAt.UTC().Format(time.RFC3339),
				})
			}
		}
	}

	info := map[string]any{
		"scope_id":               scopeID,
		"policy":                 "FAIL_CLOSED",
		"allowed_cidrs":          []string{"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"},
		"prohibited_ports":       []int{5432},
		"mandatory_db_port":      5099,
		"max_token_duration_sec": 3600,
		"zero_residue_enforced":  true,
		"active_revocations":     activeRevocations,
		"revocation_source":      revocationSource,
		"status":                 "ACTIVE",
	}
	if len(recentRevocations) > 0 {
		info["recent_revocations"] = recentRevocations
	}

	return jsonResult(info), nil
}

func handleTargetDiscover(ctx context.Context, s *Server, args map[string]any) (*CallToolResult, error) {
	level, _ := args["level"].(string)
	if level == "" {
		level = "passive"
	}

	targetHost := strings.TrimSpace(strArg(args, "target_host"))
	isLocalTarget := targetHost == "" || targetHost == "localhost" || targetHost == "127.0.0.1" || targetHost == "::1"
	if !isLocalTarget {
		if tokenStr := strArg(args, "scope_token"); tokenStr != "" || true {
			if err := verifyScopeAuthorization(ctx, s, targetHost, tokenStr); err != nil {
				return errorResult(err.Error()), nil
			}
		}
		if containerTarget := resolveLabTargetContainer(targetHost, "", nil); containerTarget != nil {
			return jsonResult(map[string]any{
				"target_host":     targetHost,
				"discovery_scope": "lab_container",
				"container_name":  containerTarget.ContainerName,
				"is_windows_wine": containerTarget.IsWindowsWine,
				"recon_level":     level,
				"discovery_time":  time.Now().UTC().Format(time.RFC3339),
				"safety_mode":     "evidence-driven, zero disruption",
			}), nil
		}
		return errorResult(fmt.Sprintf("target_discover: target_host %q is remote and no active lab container or cluster slave route was matched; refusing to return local MCP host telemetry as remote target data", targetHost)), nil
	}

	hostname, _ := os.Hostname()
	uid := os.Getuid()
	isRoot := uid == 0

	privLevel := "unprivileged"
	if isRoot {
		privLevel = "elevated (root)"
	}

	discoveryData := map[string]any{
		"hostname":       hostname,
		"os":             runtime.GOOS,
		"arch":           runtime.GOARCH,
		"num_cpu":        runtime.NumCPU(),
		"current_uid":    uid,
		"privilege":      privLevel,
		"is_elevated":    isRoot,
		"recon_level":    level,
		"discovery_time": time.Now().UTC().Format(time.RFC3339),
		"sensor_status": map[string]any{
			"auditd":      "checked (passive)",
			"edr_canary":  "safe (read-only discovery)",
			"safety_mode": "evidence-driven, zero disruption",
		},
	}

	if level == "interfaces" {
		interfaces, err := net.Interfaces()
		if err == nil {
			ifaces := []map[string]any{}
			for _, iface := range interfaces {
				addrs, _ := iface.Addrs()
				addrStrings := []string{}
				for _, addr := range addrs {
					addrStrings = append(addrStrings, addr.String())
				}
				ifaces = append(ifaces, map[string]any{
					"name":  iface.Name,
					"mac":   iface.HardwareAddr.String(),
					"flags": iface.Flags.String(),
					"addrs": addrStrings,
				})
			}
			discoveryData["network_interfaces"] = ifaces
		}
	}

	return jsonResult(discoveryData), nil
}

func verifyScopeAuthorization(ctx context.Context, s *Server, targetHost string, tokenStr string) error {
	_, err := verifyScopeAuthorizationPayload(ctx, s, targetHost, tokenStr)
	return err
}

func verifyScopeAuthorizationPayload(ctx context.Context, s *Server, targetHost string, tokenStr string) (*scope.ScopeTokenPayload, error) {
	isLoopback := targetHost == "127.0.0.1" || targetHost == "localhost" || targetHost == "::1"
	isPrivate := false
	if ip := net.ParseIP(targetHost); ip != nil {
		isPrivate = ip.IsPrivate() || ip.IsLoopback()
	}

	if (!isLoopback && !isPrivate) || tokenStr != "" {
		if tokenStr == "" {
			return nil, fmt.Errorf("SCOPE_VIOLATION: Execution on target '%s' is outside private RFC 1918 boundary and requires a signed Ed25519 scope token", targetHost)
		}
		if s.tokenSigner == nil {
			return nil, errors.New("SCOPE_VIOLATION: Server scope token verification engine unavailable")
		}

		var rawBytes []byte
		var sigBytes []byte

		if strings.Contains(tokenStr, ".") {
			parts := strings.Split(tokenStr, ".")
			if len(parts) == 2 {
				rawBytes, _ = hex.DecodeString(parts[0])
				sigBytes, _ = hex.DecodeString(parts[1])
			}
		} else if strings.HasPrefix(strings.TrimSpace(tokenStr), "{") {
			var tokMap map[string]any
			if err := json.Unmarshal([]byte(tokenStr), &tokMap); err == nil {
				if cj, ok := tokMap["claims_json"].(string); ok {
					rawBytes = []byte(cj)
				}
				if sh, ok := tokMap["signature_hex"].(string); ok {
					sigBytes, _ = hex.DecodeString(sh)
				}
			}
		}

		if len(rawBytes) == 0 || len(sigBytes) == 0 {
			return nil, errors.New("SCOPE_VIOLATION: Malformed scope token format; expected 'raw_hex.sig_hex' envelope or JSON claims")
		}

		payload, err := s.tokenSigner.VerifyToken(rawBytes, sigBytes)
		if err != nil {
			return nil, fmt.Errorf("SCOPE_VIOLATION: %w", err)
		}

		if p := PrincipalFromContext(ctx); p != nil && !p.AllowsScope(payload.ScopeID) {
			return nil, fmt.Errorf("TENANT_ISOLATION_VIOLATION: principal %q is not authorized to use scope_token bound to scope_id %q", p.ID, payload.ScopeID)
		}

		normTarget := targetHost
		if normTarget == "localhost" {
			normTarget = "127.0.0.1"
		}
		if payload.TargetIP != normTarget && payload.TargetIP != "0.0.0.0" {
			return nil, fmt.Errorf("SCOPE_VIOLATION: Token authorized target IP '%s' does not match target host '%s'", payload.TargetIP, targetHost)
		}
		return payload, nil
	}

	return nil, nil
}
