package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"testing"

	relayv1 "github.com/Felag-Engineering/relay/relay/internal/relay/v1"
	"google.golang.org/grpc/test/bufconn"
)

// openNodeTunnel dials lis presenting cert, opens a Tunnel on ctx and completes
// the Hello/Ping exchange. The Relay registers the Node before it sends the
// Ping, so the Node is registered and connected when this returns. Any failure
// fails t.
func openNodeTunnel(ctx context.Context, t *testing.T, lis *bufconn.Listener, cert tls.Certificate, pool *x509.CertPool, hello *relayv1.Hello) tunnelStream {
	t.Helper()
	conn := dialTLS(t, lis, &tls.Config{Certificates: []tls.Certificate{cert}, RootCAs: pool})
	stream := openStream(ctx, t, conn)
	helloThenPing(t, stream, hello)
	return stream
}

// requireTunnelRefused fails t unless a Tunnel presenting cert is refused, at
// the TLS handshake, at Open or as the reply to its Hello: how a revoked Node
// certificate is refused depends on where the denylist check lands. what names
// the case in the failure.
func requireTunnelRefused(ctx context.Context, t *testing.T, lis *bufconn.Listener, cert tls.Certificate, pool *x509.CertPool, what string) {
	t.Helper()
	conn := dialTLS(t, lis, &tls.Config{Certificates: []tls.Certificate{cert}, RootCAs: pool})
	stream, err := relayv1.NewTunnelClient(conn).Open(ctx)
	if err == nil {
		_ = stream.Send(&relayv1.DaemonMessage{Body: &relayv1.DaemonMessage_Hello{Hello: &relayv1.Hello{}}})
		_, err = stream.Recv()
	}
	if err == nil {
		t.Fatalf("expected %s to be refused, got nil", what)
	}
}
