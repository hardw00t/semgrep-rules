package main

import (
	"crypto/tls"
	"crypto/x509"
	"io/ioutil"
	"net/http"
)

func vulnerableHTTPSClient() *http.Client {
	// ruleid: insecure-tls-skip-verify
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
		},
	}
	client := &http.Client{Transport: tr}
	return client
}

func vulnerableTLSConfig() *tls.Config {
	// ruleid: insecure-tls-skip-verify
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
	}
}

func vulnerableAssignment() *tls.Config {
	// ruleid: insecure-tls-skip-verify
	config := &tls.Config{}
	config.InsecureSkipVerify = true
	return config
}

func vulnerableDialer() *tls.Config {
	// ruleid: insecure-tls-skip-verify
	tlsConfig := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		},
	}
	return tlsConfig
}

func secureHTTPSClient() *http.Client {
	// ok: insecure-tls-skip-verify
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
	client := &http.Client{Transport: tr}
	return client
}

func secureTLSConfig() *tls.Config {
	// ok: insecure-tls-skip-verify
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: false,
	}
}

func secureWithCustomCA() (*http.Client, error) {
	// ok: insecure-tls-skip-verify
	caCert, err := ioutil.ReadFile("/path/to/ca-cert.pem")
	if err != nil {
		return nil, err
	}

	caCertPool := x509.NewCertPool()
	caCertPool.AppendCertsFromPEM(caCert)

	tlsConfig := &tls.Config{
		RootCAs:    caCertPool,
		MinVersion: tls.VersionTLS12,
	}

	tr := &http.Transport{TLSClientConfig: tlsConfig}
	client := &http.Client{Transport: tr}
	return client, nil
}

func secureDefaultConfig() *http.Client {
	// ok: insecure-tls-skip-verify
	client := &http.Client{}
	return client
}

func secureTLSConfigExplicit() *tls.Config {
	// ok: insecure-tls-skip-verify
	config := &tls.Config{
		MinVersion: tls.VersionTLS13,
	}
	// Explicitly keeping certificate validation enabled
	config.InsecureSkipVerify = false
	return config
}
