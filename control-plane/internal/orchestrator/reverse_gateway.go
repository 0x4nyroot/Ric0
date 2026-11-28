package orchestrator

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"

	"github.com/rric00/control-plane/pkg/protocol"
)

// ReverseGatewayMode defines the operating mode for egress reverse mesh.
type ReverseGatewayMode string

const (
	ReverseModeDirectTCP ReverseGatewayMode = "direct_tcp"
	ReverseModeWebSocket ReverseGatewayMode = "websocket"
)

// ReverseGatewayConfig defines options for the reverse connection mesh gateway.
type ReverseGatewayConfig struct {
	ListenAddr string             // Address to accept inbound reverse dials (e.g. ":8443" or "127.0.0.1:0")
	Mode       ReverseGatewayMode // Direct TCP or WebSocket
	WSPath     string             // URI path for WebSocket mode (default: "/wire/v3")
	TLSConfig  *tls.Config        // Optional TLS 1.3 / mTLS listener configuration (enables WSS or TLS-wrapped Wire v3)
}

// ReverseConnectionGateway accepts inbound reverse dial connections from runners
// deployed in egress-restricted environments (DMZ / banking VLANs) and transparently
// wires them into the Control Plane's WireDispatcher.
type ReverseConnectionGateway struct {
	cfg        ReverseGatewayConfig
	dispatcher *WireDispatcher

	tcpListener net.Listener
	wsGateway   *protocol.WebSocketGatewayListener

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	activeConnCount atomic.Int64
	closed          atomic.Bool
}

// NewReverseConnectionGateway creates a new reverse connection gateway bound to a WireDispatcher.
func NewReverseConnectionGateway(cfg ReverseGatewayConfig, dispatcher *WireDispatcher) (*ReverseConnectionGateway, error) {
	if dispatcher == nil {
		return nil, errors.New("dispatcher cannot be nil")
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:0"
	}
	if cfg.Mode == "" {
		cfg.Mode = ReverseModeDirectTCP
	}
	if cfg.WSPath == "" {
		cfg.WSPath = "/wire/v3"
	}

	ctx, cancel := context.WithCancel(context.Background())
	return &ReverseConnectionGateway{
		cfg:        cfg,
		dispatcher: dispatcher,
		ctx:        ctx,
		cancel:     cancel,
	}, nil
}

// Start launches the reverse connection listener.
func (gw *ReverseConnectionGateway) Start() error {
	if gw.cfg.Mode == ReverseModeWebSocket {
		wsListener, err := protocol.NewWebSocketGatewayListenerWithTLS(gw.cfg.ListenAddr, gw.cfg.WSPath, gw.cfg.TLSConfig, func(c net.Conn) {
			gw.activeConnCount.Add(1)
			gw.dispatcher.HandleConnection(c)
		})
		if err != nil {
			return fmt.Errorf("failed to start websocket reverse gateway: %w", err)
		}
		gw.wsGateway = wsListener
		return nil
	}

	// Direct TCP (or TLS/mTLS over TCP) mode
	addr, err := net.ResolveTCPAddr("tcp", gw.cfg.ListenAddr)
	if err != nil {
		return err
	}
	rawL, err := net.ListenTCP("tcp", addr)
	if err != nil {
		return fmt.Errorf("failed to start tcp reverse gateway: %w", err)
	}
	var l net.Listener = rawL
	if gw.cfg.TLSConfig != nil {
		l = tls.NewListener(rawL, gw.cfg.TLSConfig)
	}
	gw.tcpListener = l

	gw.wg.Add(1)
	go gw.acceptLoop()
	return nil
}

func (gw *ReverseConnectionGateway) acceptLoop() {
	defer gw.wg.Done()

	for {
		conn, err := gw.tcpListener.Accept()
		if err != nil {
			select {
			case <-gw.ctx.Done():
				return
			default:
				continue
			}
		}

		gw.activeConnCount.Add(1)
		gw.dispatcher.HandleConnection(conn)
	}
}

// Addr returns the listening network address.
func (gw *ReverseConnectionGateway) Addr() net.Addr {
	if gw.wsGateway != nil {
		return gw.wsGateway.Addr()
	}
	if gw.tcpListener != nil {
		return gw.tcpListener.Addr()
	}
	return nil
}

// ActiveConnections returns the total count of accepted reverse connections.
func (gw *ReverseConnectionGateway) ActiveConnections() int64 {
	return gw.activeConnCount.Load()
}

// Close gracefully stops the reverse connection gateway.
func (gw *ReverseConnectionGateway) Close() error {
	if !gw.closed.CompareAndSwap(false, true) {
		return nil
	}
	gw.cancel()

	var err error
	if gw.wsGateway != nil {
		err = gw.wsGateway.Close()
	}
	if gw.tcpListener != nil {
		err = gw.tcpListener.Close()
	}
	gw.wg.Wait()
	return err
}
