//go:build unix

package server_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/server"
)

func certificate(t *testing.T) (cert, key string, pool *x509.CertPool) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalECPrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cert, key = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for path, block := range map[string]*pem.Block{cert: {Type: "CERTIFICATE", Bytes: der}, key: {Type: "EC " + "PRIVATE KEY", Bytes: encoded}} {
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(parsed)
	return cert, key, pool
}

func TestTLSTakesNothingOlderThanOnePointTwo(t *testing.T) {
	cert, key, pool := certificate(t)
	l, err := server.Listen("127.0.0.1:0", cert, key)
	if err != nil {
		t.Fatal(err)
	}
	h := server.HTTP(setup(t).s, nil)
	go h.Serve(l)
	defer h.Close()
	get := func(most uint16) error {
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS10, MaxVersion: most}}}
		response, err := client.Get("https://" + l.Addr().String() + "/healthz")
		if err == nil {
			response.Body.Close()
		}
		return err
	}
	if err := get(tls.VersionTLS12); err != nil {
		t.Error(err)
	}
	if err := get(tls.VersionTLS11); err == nil {
		t.Error("TLS 1.1 was spoken")
	}
	if _, err := server.Listen("127.0.0.1:0", cert, filepath.Join(t.TempDir(), "none")); err == nil {
		t.Error("half a certificate")
	}
}

// An operator who names every IPv4 address has not named an IPv6 one.
func TestAnIPv4AddressServesIPv4Only(t *testing.T) {
	cert, key, _ := certificate(t)
	for _, c := range []struct{ listen, host string }{{"0.0.0.0:0", "0.0.0.0"}, {"127.0.0.1:0", "127.0.0.1"}} {
		l, err := server.Listen(c.listen, cert, key)
		if err != nil {
			t.Fatal(err)
		}
		host, _, err := net.SplitHostPort(l.Addr().String())
		l.Close()
		if err != nil || host != c.host {
			t.Errorf("%s: serving %s, %v", c.listen, l.Addr(), err)
		}
	}
}
