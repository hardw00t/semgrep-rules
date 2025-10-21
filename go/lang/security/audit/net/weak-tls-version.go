package main

import (
	"crypto/tls"
	"net/http"
)

func vulnerableTLS10() *tls.Config {
	// ruleid: weak-tls-version
	return &tls.Config{
		MinVersion: tls.VersionTLS10,
	}
}

func vulnerableTLS11() *tls.Config {
	// ruleid: weak-tls-version
	return &tls.Config{
		MinVersion: tls.VersionTLS11,
	}
}

func vulnerableMaxVersionTLS10() *tls.Config {
	// ruleid: weak-tls-version
	return &tls.Config{
		MaxVersion: tls.VersionTLS10,
	}
}

func vulnerableMaxVersionTLS11() *tls.Config {
	// ruleid: weak-tls-version
	return &tls.Config{
		MaxVersion: tls.VersionTLS11,
	}
}

func vulnerableAssignmentTLS10() *tls.Config {
	// ruleid: weak-tls-version
	config := &tls.Config{}
	config.MinVersion = tls.VersionTLS10
	return config
}

func vulnerableAssignmentTLS11() *tls.Config {
	// ruleid: weak-tls-version
	config := &tls.Config{}
	config.MinVersion = tls.VersionTLS11
	return config
}

func vulnerableHTTPServer() *http.Server {
	// ruleid: weak-tls-version
	return &http.Server{
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS10,
		},
	}
}

func secureTLS12() *tls.Config {
	// ok: weak-tls-version
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
}

func secureTLS13() *tls.Config {
	// ok: weak-tls-version
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
	}
}

func secureHTTPServer() *http.Server {
	// ok: weak-tls-version
	return &http.Server{
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			CipherSuites: []uint16{
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			},
		},
	}
}

func secureTLSWithMaxVersion() *tls.Config {
	// ok: weak-tls-version
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS13,
	}
}

func secureDefaultTLS() *tls.Config {
	// ok: weak-tls-version
	// Default config uses secure TLS version
	return &tls.Config{}
}

func secureAssignment() *tls.Config {
	// ok: weak-tls-version
	config := &tls.Config{}
	config.MinVersion = tls.VersionTLS13
	return config
}
