package main

import (
	"crypto/tls"
	"log/slog"
	"os"
	"sync"
	"time"
)

// certReloader serves the CURRENT contents of a cert/key pair on disk.
//
// http.Server.ListenAndServeTLS(certFile, keyFile) reads the pair once,
// at startup. cert-manager renews the serving certificate (default: at
// day 75 of 90) and the kubelet swaps the mounted Secret in place, but
// a process that loaded it once keeps presenting the old one -- so a
// pod that outlives the certificate starts failing every in-cluster
// caller's handshake on day 90, with nothing having changed.
//
// It re-reads the pair whenever the cert file's mtime moves. The Secret
// volume swaps both files in one atomic symlink flip (..data), so the
// pair it loads is always a matching one. A pair that fails to load is
// logged and the previous one kept: a bad write must not take TLS down.
type certReloader struct {
	certFile, keyFile string

	mu      sync.Mutex
	cert    *tls.Certificate
	modTime time.Time
}

func newCertReloader(certFile, keyFile string) (*certReloader, error) {
	r := &certReloader{certFile: certFile, keyFile: keyFile}
	if err := r.load(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *certReloader) load() error {
	st, err := os.Stat(r.certFile)
	if err != nil {
		return err
	}
	c, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return err
	}
	r.cert, r.modTime = &c, st.ModTime()
	return nil
}

// GetCertificate is a tls.Config.GetCertificate. ponytail: one stat per
// handshake, which is nothing next to the handshake itself; throttle it
// only if a profile ever says otherwise.
func (r *certReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if st, err := os.Stat(r.certFile); err == nil && !st.ModTime().Equal(r.modTime) {
		if err := r.load(); err != nil {
			slog.Error("could not reload the TLS serving certificate -- still serving the previous one",
				"cert", r.certFile, "err", err)
		} else {
			slog.Info("reloaded the TLS serving certificate", "cert", r.certFile)
		}
	}
	return r.cert, nil
}
