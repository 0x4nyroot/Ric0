package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rric00/control-plane/internal/cluster"
	"github.com/rric00/control-plane/internal/detection"
	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/oast"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/worm"
	ricov3 "github.com/rric00/control-plane/pkg/proto/v3"
	"google.golang.org/grpc"
)

// ServerOptions configures the MCP server instance.
type ServerOptions struct {
	ProjectRoot     string
	Logger          *log.Logger
	TokenSigner     *scope.TokenSigner
	DBPool          *pgxpool.Pool
	MasterGRPCAddr  string
	ClusterTLS      cluster.ClusterTLSConfig
	ClusterClient   ricov3.MasterClusterServiceClient
	WORMStorage     worm.WORMStorage
	DetectionEngine *detection.Engine
	OASTService     *oast.Service
	DOMSidecarURL   string
	CryptoVault     *store.CryptoVault
	AuthPolicy      *AuthPolicy
}

// Server implements the Native Go Model Context Protocol (MCP) server.
type Server struct {
	projectRoot   string
	logger        *log.Logger
	tokenSigner   *scope.TokenSigner
	oastSvc       *oast.Service
	ownsOASTSvc   bool
	domSidecarURL string
	cryptoVault   *store.CryptoVault
	ownsVault     bool
	authPolicy    *AuthPolicy
	govState      *governanceState

	dbMu       sync.Mutex
	dbPool     *pgxpool.Pool
	ownsDBPool bool

	wormMu          sync.Mutex
	wormStorage     worm.WORMStorage
	wormIngester    *evidence.StreamingIngester
	wormBucketReady bool

	detectionMu     sync.Mutex
	detectionEngine *detection.Engine

	clusterMu      sync.Mutex
	masterGRPCAddr string
	clusterTLS     cluster.ClusterTLSConfig
	clusterConn    *grpc.ClientConn
	clusterClient  ricov3.MasterClusterServiceClient

	toolsMu   sync.RWMutex
	tools     map[string]RegisteredTool

	resourcesMu sync.RWMutex
	resources   map[string]RegisteredResource

	promptsMu sync.RWMutex
	prompts   map[string]RegisteredPrompt

	inflightMu      sync.Mutex
	inflightCancels map[string]context.CancelFunc
	progressSink    func(ProgressNotificationParams)
}

// NewServer creates a new initialized MCP server with all builtin tools, resources, and prompts.
func NewServer(opts ServerOptions) *Server {
	root := opts.ProjectRoot
	if root == "" {
		root = findProjectRoot()
	}

	logger := opts.Logger
	if logger == nil {
		logger = log.New(os.Stderr, "[RICO-MCP] ", log.LstdFlags)
	}

	signer := opts.TokenSigner
	if signer == nil {
		var err error
		defaultKeyPath := scope.DefaultScopeKeyFile
		if root != "" {
			defaultKeyPath = filepath.Join(root, scope.DefaultScopeKeyFile)
		}
		signer, _, err = scope.ResolveTokenSigner(defaultKeyPath, false)
		if err != nil {
			signer, err = scope.GenerateTokenSigner()
			if err != nil {
				logger.Printf("[WARN] Failed to initialize master Ed25519 token signer: %v\n", err)
			}
		}
	}

	oastSvc := opts.OASTService
	ownsOAST := false
	if oastSvc == nil {
		if svc, oErr := oast.NewService("", nil); oErr == nil {
			oastSvc = svc
			ownsOAST = true
		}
	}
	sidecarURL := strings.TrimSpace(opts.DOMSidecarURL)
	if sidecarURL == "" {
		sidecarURL = strings.TrimSpace(os.Getenv("RICO_DOM_SIDECAR_URL"))
	}

	vault := opts.CryptoVault
	ownsVault := false
	if vault == nil {
		if resolved, _, vErr := store.ResolveCryptoVault(); vErr == nil {
			vault = resolved
			ownsVault = true
		} else {
			logger.Printf("[WARN] Failed to initialize CryptoVault: %v\n", vErr)
		}
	}

	s := &Server{
		projectRoot:     root,
		logger:          logger,
		tokenSigner:     signer,
		oastSvc:         oastSvc,
		ownsOASTSvc:     ownsOAST,
		domSidecarURL:   sidecarURL,
		cryptoVault:     vault,
		ownsVault:       ownsVault,
		authPolicy:      opts.AuthPolicy,
		govState:        newGovernanceState(),
		dbPool:          opts.DBPool,
		ownsDBPool:      false,
		wormStorage:     opts.WORMStorage,
		detectionEngine: opts.DetectionEngine,
		masterGRPCAddr:  opts.MasterGRPCAddr,
		clusterTLS:      opts.ClusterTLS,
		clusterClient:   opts.ClusterClient,
		tools:           make(map[string]RegisteredTool),
		resources:       make(map[string]RegisteredResource),
		prompts:         make(map[string]RegisteredPrompt),
		inflightCancels: make(map[string]context.CancelFunc),
	}
	if s.wormStorage != nil {
		s.wormIngester = evidence.NewStreamingIngester(s.wormStorage, evidence.WORMStorageConfig{
			BucketName: s.wormStorage.BucketName(),
		})
	}

	// Register builtin tools
	for _, t := range BuiltinTools() {
		s.tools[t.Tool.Name] = t
	}

	// Register builtin resources
	for _, r := range BuiltinResources() {
		s.resources[r.Resource.URI] = r
	}

	// Register builtin prompts
	for _, p := range BuiltinPrompts() {
		s.prompts[p.Prompt.Name] = p
	}

	return s
}

// TokenSigner returns the master Ed25519 token signer instance.
func (s *Server) TokenSigner() *scope.TokenSigner {
	return s.tokenSigner
}

// Close releases server-managed resources (DB pool and Master gRPC client connection).
func (s *Server) Close() {
	s.dbMu.Lock()
	if s.ownsDBPool && s.dbPool != nil {
		s.dbPool.Close()
		s.dbPool = nil
		s.ownsDBPool = false
	}
	s.dbMu.Unlock()

	s.clusterMu.Lock()
	if s.clusterConn != nil {
		_ = s.clusterConn.Close()
		s.clusterConn = nil
	}
	s.clusterMu.Unlock()

	if s.ownsOASTSvc && s.oastSvc != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = s.oastSvc.Stop(ctx)
	}

	if s.ownsVault && s.cryptoVault != nil {
		s.cryptoVault.Wipe()
		s.cryptoVault = nil
	}
}

// getDBPool loads policy-validated config (strictly Port 5099, ResolveDefaultSSLMode)
// and reuses a shared pgxpool instead of opening a new pool per MCP tool call.
func (s *Server) getDBPool(ctx context.Context) (*pgxpool.Pool, store.Config, error) {
	cfg, err := store.LoadConfigFromEnv()
	if err != nil {
		return nil, cfg, err
	}

	s.dbMu.Lock()
	defer s.dbMu.Unlock()

	if s.dbPool != nil {
		return s.dbPool, cfg, nil
	}

	pool, err := store.NewPostgresPool(ctx, cfg)
	if err != nil {
		return nil, cfg, err
	}

	s.dbPool = pool
	s.ownsDBPool = true
	return pool, cfg, nil
}

// RegisterTool registers a custom or dynamic tool.
func (s *Server) RegisterTool(tool RegisteredTool) {
	s.toolsMu.Lock()
	defer s.toolsMu.Unlock()
	s.tools[tool.Tool.Name] = tool
}

// RegisterResource registers a custom resource.
func (s *Server) RegisterResource(res RegisteredResource) {
	s.resourcesMu.Lock()
	defer s.resourcesMu.Unlock()
	s.resources[res.Resource.URI] = res
}

// RegisterPrompt registers a custom prompt.
func (s *Server) RegisterPrompt(prompt RegisteredPrompt) {
	s.promptsMu.Lock()
	defer s.promptsMu.Unlock()
	s.prompts[prompt.Prompt.Name] = prompt
}

// ServeStdio runs the server loop over standard input/output.
func (s *Server) ServeStdio(ctx context.Context, in io.Reader, out io.Writer) error {
	s.logger.Println("Native Go MCP Server starting in stdio transport mode (Protocol: 2024-11-05)...")
	scanner := bufio.NewScanner(in)
	// Bounded max line buffer: 16MB for large evidence / manifest transfers
	buf := make([]byte, 64*1024)
	scanner.Buffer(buf, 16*1024*1024)

	var writeMu sync.Mutex

	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}

		respBytes, err := s.HandleMessage(ctx, line)
		if err != nil {
			s.logger.Printf("[WARN] Error handling MCP message: %v\n", err)
		}

		if len(respBytes) > 0 {
			writeMu.Lock()
			_, _ = out.Write(respBytes)
			_, _ = out.Write([]byte("\n"))
			writeMu.Unlock()
		}
	}

	if err := scanner.Err(); err != nil && err != io.EOF {
		return fmt.Errorf("scanner error in stdio transport: %w", err)
	}

	s.logger.Println("MCP Stdio transport closed cleanly.")
	return nil
}

// HandleMessage parses and routes a single JSON-RPC 2.0 message.
func (s *Server) HandleMessage(ctx context.Context, msgBytes []byte) ([]byte, error) {
	var req Request
	if err := json.Unmarshal(msgBytes, &req); err != nil {
		errResp := ErrorResponse{
			JSONRPC: "2.0",
			ID:      nil,
			Error: JSONRPCError{
				Code:    CodeParseError,
				Message: fmt.Sprintf("Parse error: %v", err),
			},
		}
		return json.Marshal(errResp)
	}

	// Verify JSON-RPC version
	if req.JSONRPC != "2.0" {
		errResp := ErrorResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: JSONRPCError{
				Code:    CodeInvalidRequest,
				Message: "Invalid Request: jsonrpc field must be exactly '2.0'",
			},
		}
		return json.Marshal(errResp)
	}

	// Route based on method
	switch req.Method {
	case "initialize":
		return s.handleInitialize(req)

	case "notifications/initialized":
		// Notification has no response
		s.logger.Println("Client acknowledged initialization (notifications/initialized)")
		return nil, nil

	case "notifications/cancelled":
		s.handleNotificationsCancelled(req)
		return nil, nil

	case "ping":
		return s.handlePing(req)

	case "tools/list":
		return s.handleToolsList(req)

	case "tools/call":
		return s.handleToolsCall(ctx, req)

	case "resources/list":
		return s.handleResourcesList(req)

	case "resources/read":
		return s.handleResourcesRead(ctx, req)

	case "prompts/list":
		return s.handlePromptsList(req)

	case "prompts/get":
		return s.handlePromptsGet(ctx, req)

	default:
		// JSON-RPC 2.0: server MUST NOT reply to notifications (no id or notifications/*).
		if req.ID == nil || strings.HasPrefix(req.Method, "notifications/") {
			return nil, nil
		}
		// Unknown method
		errResp := ErrorResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: JSONRPCError{
				Code:    CodeMethodNotFound,
				Message: fmt.Sprintf("Method '%s' not found", req.Method),
			},
		}
		return json.Marshal(errResp)
	}
}

func (s *Server) handleInitialize(req Request) ([]byte, error) {
	res := InitializeResult{
		ProtocolVersion: ProtocolVersion,
		Capabilities: ServerCaps{
			Tools: &ToolsCapability{
				ListChanged: false,
			},
			Resources: &ResourcesCapability{
				Subscribe:   false,
				ListChanged: false,
			},
			Prompts: &PromptsCapability{
				ListChanged: false,
			},
		},
		ServerInfo: ServerInfo{
			Name:    "rric00-mcp-server",
			Version: "4.1.1",
		},
		Instructions: "Rric00 Native Go MCP Server: Evidence-Driven Security Validation Platform. All tools adhere strictly to GEMINI.md (Port 5099, fail-closed scope, ephemeral pure C runner, zero residue).",
	}

	resp := Response{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result:  res,
	}
	return json.Marshal(resp)
}

func (s *Server) handlePing(req Request) ([]byte, error) {
	resp := Response{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result:  map[string]any{},
	}
	return json.Marshal(resp)
}

func requestIDKey(id any) string {
	if id == nil {
		return ""
	}
	return fmt.Sprintf("%T:%v", id, id)
}

func (s *Server) registerInflightCancel(id any, cancel context.CancelFunc) string {
	key := requestIDKey(id)
	if key == "" || cancel == nil {
		return ""
	}
	s.inflightMu.Lock()
	if s.inflightCancels == nil {
		s.inflightCancels = make(map[string]context.CancelFunc)
	}
	s.inflightCancels[key] = cancel
	s.inflightMu.Unlock()
	return key
}

func (s *Server) unregisterInflightCancel(key string) {
	if key == "" {
		return
	}
	s.inflightMu.Lock()
	delete(s.inflightCancels, key)
	s.inflightMu.Unlock()
}

// CancelInflightRequest cancels an active JSON-RPC request or run ID if tracked.
func (s *Server) CancelInflightRequest(id any) bool {
	if id == nil {
		return false
	}
	key := requestIDKey(id)
	s.inflightMu.Lock()
	cancel, ok := s.inflightCancels[key]
	if !ok {
		if strID, isStr := id.(string); isStr {
			cancel, ok = s.inflightCancels[strID]
		}
	}
	s.inflightMu.Unlock()
	if ok && cancel != nil {
		cancel()
		return true
	}
	return false
}

// EmitProgress dispatches a notifications/progress payload if a progress sink is attached.
func (s *Server) EmitProgress(token any, progress, total float64, message string) {
	if token == nil || s.progressSink == nil {
		return
	}
	s.progressSink(ProgressNotificationParams{
		ProgressToken: token,
		Progress:      progress,
		Total:         total,
		Message:       message,
	})
}

func (s *Server) handleNotificationsCancelled(req Request) {
	var params CancelledNotificationParams
	if len(req.Params) > 0 {
		_ = json.Unmarshal(req.Params, &params)
	}
	if params.RequestID != nil {
		cancelled := s.CancelInflightRequest(params.RequestID)
		s.logger.Printf("Received notifications/cancelled for requestId=%v (cancelled=%v, reason=%q)\n", params.RequestID, cancelled, params.Reason)
	}
}

func (s *Server) handleToolsList(req Request) ([]byte, error) {
	s.toolsMu.RLock()
	tools := make([]Tool, 0, len(s.tools))
	for _, t := range s.tools {
		tools = append(tools, t.Tool)
	}
	s.toolsMu.RUnlock()

	sort.Slice(tools, func(i, j int) bool {
		return tools[i].Name < tools[j].Name
	})

	resp := Response{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result: ToolsListResult{
			Tools: tools,
		},
	}
	return json.Marshal(resp)
}

func (s *Server) handleToolsCall(ctx context.Context, req Request) ([]byte, error) {
	var params CallToolParams
	if len(req.Params) > 0 {
		if err := json.Unmarshal(req.Params, &params); err != nil {
			errResp := ErrorResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error: JSONRPCError{
					Code:    CodeInvalidParams,
					Message: fmt.Sprintf("Invalid params for tools/call: %v", err),
				},
			}
			return json.Marshal(errResp)
		}
	}

	if params.Name == "" {
		errResp := ErrorResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: JSONRPCError{
				Code:    CodeInvalidParams,
				Message: "Tool name is required",
			},
		}
		return json.Marshal(errResp)
	}

	s.toolsMu.RLock()
	regTool, exists := s.tools[params.Name]
	s.toolsMu.RUnlock()

	if !exists {
		errResp := ErrorResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: JSONRPCError{
				Code:    CodeMethodNotFound,
				Message: fmt.Sprintf("Tool '%s' not found", params.Name),
			},
		}
		return json.Marshal(errResp)
	}

	if authErr := AuthorizeToolCall(ctx, params.Name); authErr != nil {
		errResp := ErrorResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: JSONRPCError{
				Code:    -32003,
				Message: authErr.Error(),
			},
		}
		return json.Marshal(errResp)
	}

	args := params.Arguments
	if args == nil {
		args = make(map[string]any)
	}

	callCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	inflightKey := s.registerInflightCancel(req.ID, cancel)
	defer s.unregisterInflightCancel(inflightKey)

	res, err := regTool.Handler(callCtx, s, args)
	if err != nil {
		errResp := ErrorResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: JSONRPCError{
				Code:    CodeInternalError,
				Message: fmt.Sprintf("Error executing tool '%s': %v", params.Name, err),
			},
		}
		return json.Marshal(errResp)
	}

	resp := Response{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result:  res,
	}
	return json.Marshal(resp)
}

func (s *Server) handleResourcesList(req Request) ([]byte, error) {
	s.resourcesMu.RLock()
	resources := make([]Resource, 0, len(s.resources))
	for _, r := range s.resources {
		resources = append(resources, r.Resource)
	}
	s.resourcesMu.RUnlock()

	sort.Slice(resources, func(i, j int) bool {
		return resources[i].URI < resources[j].URI
	})

	resp := Response{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result: ResourcesListResult{
			Resources: resources,
		},
	}
	return json.Marshal(resp)
}

func (s *Server) handleResourcesRead(ctx context.Context, req Request) ([]byte, error) {
	var params ReadResourceParams
	if len(req.Params) > 0 {
		if err := json.Unmarshal(req.Params, &params); err != nil {
			errResp := ErrorResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error: JSONRPCError{
					Code:    CodeInvalidParams,
					Message: fmt.Sprintf("Invalid params for resources/read: %v", err),
				},
			}
			return json.Marshal(errResp)
		}
	}

	if params.URI == "" {
		errResp := ErrorResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: JSONRPCError{
				Code:    CodeInvalidParams,
				Message: "Resource URI is required",
			},
		}
		return json.Marshal(errResp)
	}

	s.resourcesMu.RLock()
	regRes, exists := s.resources[params.URI]
	if !exists && strings.HasPrefix(params.URI, "rico://oast/interactions/") {
		regRes, exists = s.resources["rico://oast/interactions/{run_id}"]
	}
	if !exists && strings.HasPrefix(params.URI, "rico://skills/") {
		regRes, exists = s.resources["rico://skills/{name}"]
	}
	if !exists && strings.HasPrefix(params.URI, "rico://workspaces/") && strings.HasSuffix(params.URI, "/summary") {
		regRes, exists = s.resources["rico://workspaces/{id}/summary"]
	}
	s.resourcesMu.RUnlock()

	if !exists {
		errResp := ErrorResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: JSONRPCError{
				Code:    CodeInvalidParams,
				Message: fmt.Sprintf("Resource '%s' not found", params.URI),
			},
		}
		return json.Marshal(errResp)
	}

	if authErr := AuthorizeResourceRead(ctx, params.URI); authErr != nil {
		errResp := ErrorResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: JSONRPCError{
				Code:    -32003,
				Message: authErr.Error(),
			},
		}
		return json.Marshal(errResp)
	}

	content, err := regRes.Handler(ctx, s, params.URI)
	if err != nil {
		errResp := ErrorResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: JSONRPCError{
				Code:    CodeInternalError,
				Message: fmt.Sprintf("Error reading resource '%s': %v", params.URI, err),
			},
		}
		return json.Marshal(errResp)
	}

	resp := Response{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result: ReadResourceResult{
			Contents: []ResourceContent{*content},
		},
	}
	return json.Marshal(resp)
}

func (s *Server) handlePromptsList(req Request) ([]byte, error) {
	s.promptsMu.RLock()
	prompts := make([]Prompt, 0, len(s.prompts))
	for _, p := range s.prompts {
		prompts = append(prompts, p.Prompt)
	}
	s.promptsMu.RUnlock()

	sort.Slice(prompts, func(i, j int) bool {
		return prompts[i].Name < prompts[j].Name
	})

	resp := Response{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result: PromptsListResult{
			Prompts: prompts,
		},
	}
	return json.Marshal(resp)
}

func (s *Server) handlePromptsGet(ctx context.Context, req Request) ([]byte, error) {
	var params GetPromptParams
	if len(req.Params) > 0 {
		if err := json.Unmarshal(req.Params, &params); err != nil {
			errResp := ErrorResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error: JSONRPCError{
					Code:    CodeInvalidParams,
					Message: fmt.Sprintf("Invalid params for prompts/get: %v", err),
				},
			}
			return json.Marshal(errResp)
		}
	}

	if params.Name == "" {
		errResp := ErrorResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: JSONRPCError{
				Code:    CodeInvalidParams,
				Message: "Prompt name is required",
			},
		}
		return json.Marshal(errResp)
	}

	s.promptsMu.RLock()
	regPrompt, exists := s.prompts[params.Name]
	s.promptsMu.RUnlock()

	if !exists {
		errResp := ErrorResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: JSONRPCError{
				Code:    CodeInvalidParams,
				Message: fmt.Sprintf("Prompt '%s' not found", params.Name),
			},
		}
		return json.Marshal(errResp)
	}

	if authErr := AuthorizePromptGet(ctx, params.Name); authErr != nil {
		errResp := ErrorResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: JSONRPCError{
				Code:    -32003,
				Message: authErr.Error(),
			},
		}
		return json.Marshal(errResp)
	}

	args := params.Arguments
	if args == nil {
		args = make(map[string]string)
	}

	res, err := regPrompt.Handler(ctx, s, args)
	if err != nil {
		errResp := ErrorResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: JSONRPCError{
				Code:    CodeInternalError,
				Message: fmt.Sprintf("Error generating prompt '%s': %v", params.Name, err),
			},
		}
		return json.Marshal(errResp)
	}

	resp := Response{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result:  res,
	}
	return json.Marshal(resp)
}

var systemDataDirs = []string{
	"/usr/share/ric0",
	"/usr/local/share/ric0",
}

func isProjectRootDir(dir string) bool {
	if info, err := os.Stat(filepath.Join(dir, "plugins")); err == nil && info.IsDir() {
		if _, err := os.Stat(filepath.Join(dir, "Makefile")); err == nil {
			return true
		}
		if pbInfo, err := os.Stat(filepath.Join(dir, "playbooks")); err == nil && pbInfo.IsDir() {
			return true
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "GEMINI.md")); err == nil {
		return true
	}
	return false
}

func findProjectRoot() string {
	if root := os.Getenv("RICO_ROOT"); root != "" {
		return root
	}

	if dir, err := os.Getwd(); err == nil {
		for {
			if isProjectRootDir(dir) {
				return dir
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}

	for _, sysDir := range systemDataDirs {
		if info, err := os.Stat(filepath.Join(sysDir, "plugins")); err == nil && info.IsDir() {
			return sysDir
		}
	}

	if home, err := os.UserHomeDir(); err == nil && home != "" {
		userDir := filepath.Join(home, ".local", "share", "ric0")
		if info, err := os.Stat(filepath.Join(userDir, "plugins")); err == nil && info.IsDir() {
			return userDir
		}
	}

	return "."
}
