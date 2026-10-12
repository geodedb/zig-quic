package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	quicgo "github.com/quic-go/quic-go"
)

func TestServerTLSConfiguration(t *testing.T) {
	if os.Getenv("QUIC_NET_SERVER_TEST_HELPER") == "1" {
		os.Args = []string{"go-net-server", "-addr", "127.0.0.1:0",
			"-cert", os.Getenv("QUIC_NET_SERVER_TEST_CERT"),
			"-key", os.Getenv("QUIC_NET_SERVER_TEST_KEY")}
		main()
		return
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"test.local"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:        true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	certPath, keyPath := filepath.Join(directory, "cert.pem"), filepath.Join(directory, "key.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	for path, contents := range map[string][]byte{
		certPath: certPEM,
		keyPath:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	} {
		if err := os.WriteFile(path, contents, 0600); err != nil {
			t.Fatal(err)
		}
	}
	command := exec.Command(os.Args[0], "-test.run=^TestServerTLSConfiguration$")
	command.Env = append(os.Environ(), "QUIC_NET_SERVER_TEST_HELPER=1",
		"QUIC_NET_SERVER_TEST_CERT="+certPath, "QUIC_NET_SERVER_TEST_KEY="+keyPath)
	stderr, err := command.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() { finished <- command.Wait() }()
	t.Cleanup(func() {
		_ = command.Process.Kill()
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			t.Error("server subprocess did not terminate")
		}
	})
	ready := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(stderr)
		for scanner.Scan() {
			if _, address, found := strings.Cut(scanner.Text(), "listening on "); found {
				ready <- address
				// Continue draining logs while the test exercises the server.
				for scanner.Scan() {
				}
				return
			}
		}
		ready <- ""
	}()
	var address string
	select {
	case address = <-ready:
		if address == "" {
			t.Fatal("server exited before listening with its TLS configuration")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("server did not begin listening")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("could not load generated test certificate")
	}
	for _, test := range []struct {
		name       string
		roots      *x509.CertPool
		serverName string
		wantError  string
	}{
		{"trusted", roots, "test.local", ""},
		{"untrusted", x509.NewCertPool(), "test.local", "unknown authority"},
		{"wrong-hostname", roots, "other.local", "not other.local"},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			connection, err := quicgo.DialAddr(ctx, address, &tls.Config{
				RootCAs: test.roots, ServerName: test.serverName, NextProtos: []string{"h3"},
			}, nil)
			if connection != nil {
				defer connection.CloseWithError(0, "test complete")
			}
			if test.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantError) {
					t.Fatalf("expected certificate error containing %q, got %v", test.wantError, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("verified TLS handshake: %v", err)
			}
		})
	}
}
