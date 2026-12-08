package webprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/metadata"
	rpbv1 "google.golang.org/grpc/reflection/grpc_reflection_v1"
	rpb "google.golang.org/grpc/reflection/grpc_reflection_v1alpha"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/descriptorpb"
)

func init() {
	encoding.RegisterCodec(rawBytesCodec{})
}

type rawBytesCodec struct{}

func (rawBytesCodec) Marshal(v any) ([]byte, error) {
	if b, ok := v.([]byte); ok {
		return b, nil
	}
	if m, ok := v.(proto.Message); ok {
		return proto.Marshal(m)
	}
	return nil, fmt.Errorf("unsupported marshal type %T", v)
}

func (rawBytesCodec) Unmarshal(data []byte, v any) error {
	if p, ok := v.(*[]byte); ok {
		*p = append((*p)[:0], data...)
		return nil
	}
	if m, ok := v.(proto.Message); ok {
		return proto.Unmarshal(data, m)
	}
	return fmt.Errorf("unsupported unmarshal type %T", v)
}

func (rawBytesCodec) Name() string {
	return "proto"
}

// GRPCAuditOptions configures gRPC Server Reflection discovery, metadata AuthZ diff, and boundary probing.
type GRPCAuditOptions struct {
	TargetHost  string        `json:"target_host"`
	TargetPort  int           `json:"target_port"`
	UseTLS      bool          `json:"use_tls,omitempty"`
	StrictTLS   bool          `json:"strict_tls,omitempty"`
	CACertPEM   string        `json:"ca_cert_pem,omitempty"`
	Profiles    []AuthProfile `json:"profiles,omitempty"`
	MaxMethods  int           `json:"max_methods,omitempty"`
	TimeoutSec  int           `json:"timeout_seconds,omitempty"`
}

// GRPCServiceSummary describes a gRPC service and its methods discovered via Server Reflection.
type GRPCServiceSummary struct {
	Name    string   `json:"name"`
	Methods []string `json:"methods"`
}

// GRPCFinding records a confirmed gRPC reflection, authz, or boundary handling gap.
type GRPCFinding struct {
	CheckID      string  `json:"check_id"`
	Title        string  `json:"title"`
	Verdict      string  `json:"verdict"`
	Severity     string  `json:"severity"`
	CWE          string  `json:"cwe"`
	CVSSv4Vector string  `json:"cvss_v4_vector,omitempty"`
	CVSSv4Score  float64 `json:"cvss_v4_score,omitempty"`
	Method       string  `json:"method,omitempty"`
	Evidence     string  `json:"evidence"`
	Remediation  string  `json:"remediation"`
}

// GRPCAuditReport summarizes gRPC Server Reflection, metadata AuthZ diff, and message boundary validation.
type GRPCAuditReport struct {
	TargetAddr        string               `json:"target_addr"`
	ReflectionEnabled bool                 `json:"reflection_enabled"`
	Services          []GRPCServiceSummary `json:"services,omitempty"`
	FindingsCount     int                  `json:"findings_count"`
	Findings          []GRPCFinding        `json:"findings"`
	OverallVerdict    string               `json:"overall_verdict"`
	DurationMs        int64                `json:"duration_ms"`
}

// ExecuteGRPCAudit performs gRPC Server Reflection enumeration, metadata JWT AuthZ diff, and boundary testing.
func ExecuteGRPCAudit(ctx context.Context, opts GRPCAuditOptions) (*GRPCAuditReport, error) {
	start := time.Now()
	normHost, err := ValidateAndNormalizeTargetHost(opts.TargetHost)
	if err != nil {
		return nil, err
	}
	port := opts.TargetPort
	if port <= 0 {
		if opts.UseTLS {
			port = 443
		} else {
			port = 50051
		}
	}
	if port == 5432 {
		return nil, fmt.Errorf("SCOPE_VIOLATION: port 5432 is prohibited")
	}
	timeout := opts.TimeoutSec
	if timeout <= 0 || timeout > 30 {
		timeout = 6
	}
	maxMethods := opts.MaxMethods
	if maxMethods <= 0 {
		maxMethods = 12
	}

	addr := net.JoinHostPort(normHost, fmt.Sprintf("%d", port))
	var dialOpt grpc.DialOption
	if opts.UseTLS {
		tlsCfg := &tls.Config{InsecureSkipVerify: !opts.StrictTLS, ServerName: normHost} //nolint:gosec // controlled by StrictTLS
		if strings.TrimSpace(opts.CACertPEM) != "" {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM([]byte(opts.CACertPEM)) {
				return nil, fmt.Errorf("invalid ca_cert_pem")
			}
			tlsCfg.RootCAs = pool
		}
		dialOpt = grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg))
	} else {
		dialOpt = grpc.WithTransportCredentials(insecure.NewCredentials())
	}

	conn, err := grpc.NewClient(addr, dialOpt)
	if err != nil {
		return nil, fmt.Errorf("grpc dial %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()

	rep := &GRPCAuditReport{
		TargetAddr: addr,
		Findings:   make([]GRPCFinding, 0),
	}
	addFinding := func(id, title, verdict, sev, cwe, meth, ev, rem string) {
		cls := ClassifyFinding(verdict, "OWASP-API9:2023", cwe, sev)
		rep.Findings = append(rep.Findings, GRPCFinding{
			CheckID: id, Title: title, Verdict: verdict, Severity: sev, CWE: cwe,
			CVSSv4Vector: cls.CVSSv4Vector, CVSSv4Score: cls.CVSSv4Score,
			Method: meth, Evidence: ev, Remediation: rem,
		})
	}

	callCtx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()

	// 1. Discover services via gRPC Server Reflection (v1alpha then v1)
	services, reflectErr := reflectGRPCServices(callCtx, conn)
	if reflectErr == nil && len(services) > 0 {
		rep.ReflectionEnabled = true
		rep.Services = services
		addFinding("grpc_reflection_enabled", "gRPC Server Reflection Enabled",
			"GRPC_REFLECTION_EXPOSED", "low", "CWE-200", "",
			fmt.Sprintf("Server Reflection exposed %d service(s).", len(services)),
			"Disable gRPC Server Reflection in production deployments.")
	}

	// 2. Method-level metadata AuthZ diff & malformed/boundary input test
	var methodPaths []string
	for _, s := range rep.Services {
		if strings.HasPrefix(s.Name, "grpc.reflection.") {
			continue
		}
		for _, m := range s.Methods {
			methodPaths = append(methodPaths, fmt.Sprintf("/%s/%s", s.Name, m))
			if len(methodPaths) >= maxMethods {
				break
			}
		}
		if len(methodPaths) >= maxMethods {
			break
		}
	}

	rawCodecCallOpt := grpc.CallContentSubtype("proto")
	_ = rawCodecCallOpt

	for _, fullMethod := range methodPaths {
		if callCtx.Err() != nil {
			break
		}
		if len(opts.Profiles) >= 2 {
			owner := opts.Profiles[0]
			ownerCode, _ := invokeRawGRPC(callCtx, conn, fullMethod, &owner, []byte{})
			if ownerCode == codes.OK {
				for _, other := range opts.Profiles[1:] {
					otherCode, _ := invokeRawGRPC(callCtx, conn, fullMethod, &other, []byte{})
					if otherCode == codes.OK && (strings.EqualFold(other.Role, "anonymous") || strings.EqualFold(other.Role, "member") || strings.EqualFold(other.Role, "readonly")) {
						if strings.Contains(strings.ToLower(fullMethod), "admin") || strings.EqualFold(other.Role, "anonymous") {
							addFinding("grpc_metadata_authz:"+fullMethod,
								fmt.Sprintf("gRPC Metadata AuthZ Bypass (%s as %s)", fullMethod, other.Name),
								"GRPC_AUTHZ_BYPASS_CONFIRMED", "high", "CWE-862", fullMethod,
								fmt.Sprintf("Caller %q (role=%s) received codes.OK on %s", other.Name, other.Role, fullMethod),
								"Validate JWT/mTLS credentials and RBAC in gRPC unary/stream interceptors.")
							break
						}
					}
				}
			}
		}

		// Boundary / malformed wire protobuf payload (invalid varint/wire tag 0xFF 0xFF 0xFF 0xFF)
		var caller *AuthProfile
		if len(opts.Profiles) > 0 {
			caller = &opts.Profiles[0]
		}
		badCode, badErr := invokeRawGRPC(callCtx, conn, fullMethod, caller, []byte{0xff, 0xff, 0xff, 0xff, 0x0f})
		if badCode == codes.Internal || badCode == codes.Unknown {
			addFinding("grpc_malformed_boundary:"+fullMethod,
				fmt.Sprintf("gRPC Unhandled Internal Error on Malformed Protobuf (%s)", fullMethod),
				"GRPC_BOUNDARY_HANDLING_WEAK", "medium", "CWE-20", fullMethod,
				fmt.Sprintf("Malformed wire message triggered %s: %s", badCode.String(), badErr),
				"Return codes.InvalidArgument cleanly for malformed or oversized protobuf inputs.")
		}
	}

	rep.FindingsCount = len(rep.Findings)
	if rep.FindingsCount > 0 {
		rep.OverallVerdict = "GRPC_FINDINGS_CONFIRMED"
	} else {
		rep.OverallVerdict = "GRPC_CONTROLS_VERIFIED"
	}
	rep.DurationMs = time.Since(start).Milliseconds()
	return rep, nil
}

func reflectGRPCServices(ctx context.Context, conn *grpc.ClientConn) ([]GRPCServiceSummary, error) {
	// Try v1alpha first
	if svcs, err := reflectV1Alpha(ctx, conn); err == nil && len(svcs) > 0 {
		return svcs, nil
	}
	return reflectV1(ctx, conn)
}

func reflectV1Alpha(ctx context.Context, conn *grpc.ClientConn) ([]GRPCServiceSummary, error) {
	cli := rpb.NewServerReflectionClient(conn)
	stream, err := cli.ServerReflectionInfo(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = stream.CloseSend() }()

	if err := stream.Send(&rpb.ServerReflectionRequest{
		MessageRequest: &rpb.ServerReflectionRequest_ListServices{ListServices: "*"},
	}); err != nil {
		return nil, err
	}
	resp, err := stream.Recv()
	if err != nil {
		return nil, err
	}
	listResp := resp.GetListServicesResponse()
	if listResp == nil {
		return nil, fmt.Errorf("empty reflection list response")
	}

	var out []GRPCServiceSummary
	for _, svc := range listResp.GetService() {
		name := strings.TrimSpace(svc.GetName())
		if name == "" {
			continue
		}
		var methods []string
		if err := stream.Send(&rpb.ServerReflectionRequest{
			MessageRequest: &rpb.ServerReflectionRequest_FileContainingSymbol{FileContainingSymbol: name},
		}); err == nil {
			if fResp, rErr := stream.Recv(); rErr == nil && fResp.GetFileDescriptorResponse() != nil {
				methods = extractMethodsFromFileDescBytes(fResp.GetFileDescriptorResponse().GetFileDescriptorProto(), name)
			}
		}
		out = append(out, GRPCServiceSummary{Name: name, Methods: methods})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func reflectV1(ctx context.Context, conn *grpc.ClientConn) ([]GRPCServiceSummary, error) {
	cli := rpbv1.NewServerReflectionClient(conn)
	stream, err := cli.ServerReflectionInfo(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = stream.CloseSend() }()

	if err := stream.Send(&rpbv1.ServerReflectionRequest{
		MessageRequest: &rpbv1.ServerReflectionRequest_ListServices{ListServices: "*"},
	}); err != nil {
		return nil, err
	}
	resp, err := stream.Recv()
	if err != nil {
		return nil, err
	}
	listResp := resp.GetListServicesResponse()
	if listResp == nil {
		return nil, fmt.Errorf("empty reflection v1 list response")
	}

	var out []GRPCServiceSummary
	for _, svc := range listResp.GetService() {
		name := strings.TrimSpace(svc.GetName())
		if name == "" {
			continue
		}
		var methods []string
		if err := stream.Send(&rpbv1.ServerReflectionRequest{
			MessageRequest: &rpbv1.ServerReflectionRequest_FileContainingSymbol{FileContainingSymbol: name},
		}); err == nil {
			if fResp, rErr := stream.Recv(); rErr == nil && fResp.GetFileDescriptorResponse() != nil {
				methods = extractMethodsFromFileDescBytes(fResp.GetFileDescriptorResponse().GetFileDescriptorProto(), name)
			}
		}
		out = append(out, GRPCServiceSummary{Name: name, Methods: methods})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func extractMethodsFromFileDescBytes(blobs [][]byte, fullSvcName string) []string {
	var methods []string
	for _, raw := range blobs {
		var fdp descriptorpb.FileDescriptorProto
		if err := proto.Unmarshal(raw, &fdp); err != nil {
			continue
		}
		pkg := fdp.GetPackage()
		for _, sd := range fdp.GetService() {
			candidate := sd.GetName()
			if pkg != "" {
				candidate = pkg + "." + candidate
			}
			if candidate == fullSvcName {
				for _, md := range sd.GetMethod() {
					methods = append(methods, md.GetName())
				}
			}
		}
	}
	return uniqueNonEmptyStrings(methods)
}

func invokeRawGRPC(ctx context.Context, conn *grpc.ClientConn, fullMethod string, prof *AuthProfile, payload []byte) (codes.Code, string) {
	callCtx := ctx
	if prof != nil && prof.AuthBearer != "" {
		callCtx = metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+prof.AuthBearer))
	}
	var out []byte
	err := conn.Invoke(callCtx, fullMethod, payload, &out)
	if err == nil {
		return codes.OK, ""
	}
	st, _ := status.FromError(err)
	return st.Code(), st.Message()
}
