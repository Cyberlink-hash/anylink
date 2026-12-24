package handler

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDeviceTLS(t *testing.T) {
	makeKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	caKey := makeKey()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	sign := func(template *x509.Certificate, key *ecdsa.PrivateKey) []byte {
		der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: sign(ca, caKey)}), 0600); err != nil {
		t.Fatal(err)
	}
	key := makeKey()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, DNSNames: []string{"vpn.test"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	der := sign(leaf, key)
	pair := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}}
	if err := configureDeviceCA(cfg, ""); err != nil || cfg.ClientAuth != tls.NoClientCert {
		t.Fatal("legacy config changed")
	}
	if err := configureDeviceCA(cfg, path); err != nil {
		t.Fatal(err)
	}
	for _, present := range []bool{false, true} {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		_ = a.SetDeadline(time.Now().Add(3 * time.Second))
		server := tls.Server(a, cfg)
		clientConfig := &tls.Config{RootCAs: cfg.ClientCAs, ServerName: "vpn.test"}
		want := ""
		if present {
			clientConfig.Certificates = []tls.Certificate{pair}
			want = fmt.Sprintf("%x", sha256.Sum256(der))
		}
		done := make(chan error, 1)
		go func() { done <- tls.Client(b, clientConfig).Handshake() }()
		if err := server.Handshake(); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		state := server.ConnectionState()
		if deviceFingerprint(&http.Request{TLS: &state}) != want {
			t.Fatal("unexpected verified identity")
		}
	}
}
