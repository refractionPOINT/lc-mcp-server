package testutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const streamHost = "stream.limacharlie.io"

// FakeStream is a local stand-in for the live stream that sensor answers arrive on, so a live command can be
// driven end to end through the real SDK. The SDK has no setting for the stream's address, but it honours
// HTTPS_PROXY: the proxy here sends every connection to the fake.
type FakeStream struct {
	mu    sync.Mutex
	conns map[string]*websocket.Conn // by investigation ID
}

// InstallFakeStream starts the fake stream and points this process at it. The proxy and the trusted certificates
// are read once per process, so call it from TestMain, before any test touches the SDK. dir is for its certificate.
func InstallFakeStream(dir string) (*FakeStream, func(), error) {
	cert, err := selfSigned(filepath.Join(dir, "stream.pem"))
	if err != nil {
		return nil, nil, err
	}
	f := &FakeStream{conns: map[string]*websocket.Conn{}}
	stream := httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	stream.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	stream.StartTLS()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != streamHost+":443" {
			http.Error(w, "only the live stream is faked", http.StatusForbidden)
			return
		}
		upstream, err := net.Dial("tcp", stream.Listener.Addr().String())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		client, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			_ = upstream.Close()
			return
		}
		_, _ = io.WriteString(client, "HTTP/1.1 200 OK\r\n\r\n")
		pipe := func(dst, src net.Conn) {
			_, _ = io.Copy(dst, src)
			_ = dst.Close()
			_ = src.Close()
		}
		go pipe(upstream, client)
		go pipe(client, upstream)
	}))
	for _, name := range []string{"NO_PROXY", "no_proxy", "https_proxy"} {
		_ = os.Unsetenv(name)
	}
	_ = os.Setenv("HTTPS_PROXY", proxy.URL)
	_ = os.Setenv("SSL_CERT_FILE", filepath.Join(dir, "stream.pem"))
	return f, func() { proxy.Close(); stream.CloseClientConnections(); stream.Close() }, nil
}

func (f *FakeStream) serve(w http.ResponseWriter, r *http.Request) {
	conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	var hello struct {
		InvestigationID string `json:"inv_id"`
	}
	if conn.ReadJSON(&hello) != nil {
		return
	}
	f.mu.Lock()
	f.conns[hello.InvestigationID] = conn
	err = conn.WriteJSON(map[string]string{"__trace": "connected"})
	f.mu.Unlock()
	for err == nil {
		_, _, err = conn.ReadMessage()
	}
	f.mu.Lock()
	delete(f.conns, hello.InvestigationID)
	f.mu.Unlock()
}

// Answer delivers a sensor's answer to the command sent with this investigation ID.
func (f *FakeStream) Answer(investigationID, eventType string, event map[string]interface{}) {
	listener, _, _ := strings.Cut(investigationID, "/")
	f.mu.Lock()
	defer f.mu.Unlock()
	if conn := f.conns[listener]; conn != nil {
		_ = conn.WriteJSON(map[string]interface{}{
			"routing": map[string]string{"investigation_id": investigationID, "event_type": eventType},
			"event":   event,
		})
	}
}

// Listeners returns how many calls are still connected to the stream.
func (f *FakeStream) Listeners() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.conns)
}

// selfSigned makes a certificate for the stream's host and writes its public half to path.
func selfSigned(path string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: streamHost},
		DNSNames:              []string{streamHost},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	public := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, public, 0o600); err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
