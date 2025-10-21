package main

import (
	"crypto/tls"
	"net/http"
)

func vulnerableRC4Cipher() *tls.Config {
	return &tls.Config{
		CipherSuites: []uint16{
			// ruleid: weak-cipher-suites
			tls.TLS_RSA_WITH_RC4_128_SHA,
		},
	}
}

func vulnerable3DESCipher() *tls.Config {
	return &tls.Config{
		CipherSuites: []uint16{
			// ruleid: weak-cipher-suites
			tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
		},
	}
}

func vulnerableECDHERC4Cipher() *tls.Config {
	return &tls.Config{
		CipherSuites: []uint16{
			// ruleid: weak-cipher-suites
			tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA,
		},
	}
}

func vulnerableCBCCipher() *tls.Config {
	return &tls.Config{
		CipherSuites: []uint16{
			// ruleid: weak-cipher-suites
			tls.TLS_RSA_WITH_AES_128_CBC_SHA,
		},
	}
}

func vulnerableMixedCiphers() *tls.Config {
	return &tls.Config{
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			// ruleid: weak-cipher-suites
			tls.TLS_RSA_WITH_RC4_128_SHA,
		},
	}
}

func vulnerableHTTPServer() *http.Server {
	return &http.Server{
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			CipherSuites: []uint16{
				// ruleid: weak-cipher-suites
				tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
			},
		},
	}
}

func secureGCMCiphers() *tls.Config {
	// ok: weak-cipher-suites
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
	}
}

func secureChaCha20Cipher() *tls.Config {
	// ok: weak-cipher-suites
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
		},
	}
}

func secureModernCiphers() *tls.Config {
	// ok: weak-cipher-suites
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
		},
	}
}

func secureHTTPServer() *http.Server {
	// ok: weak-cipher-suites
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

func secureDefaultCiphers() *tls.Config {
	// ok: weak-cipher-suites
	// Using default cipher suites which are secure
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
}
