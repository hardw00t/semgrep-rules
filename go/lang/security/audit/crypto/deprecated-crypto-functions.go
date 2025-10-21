package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

func vulnerableEncrypt(publicKey *rsa.PublicKey, plaintext []byte) ([]byte, error) {
	// ruleid: deprecated-crypto-functions
	ciphertext, err := rsa.EncryptPKCS1v15(rand.Reader, publicKey, plaintext)
	return ciphertext, err
}

func vulnerableSign(privateKey *rsa.PrivateKey, message []byte) ([]byte, error) {
	hash := sha256.Sum256(message)
	// ruleid: deprecated-crypto-functions
	signature, err := rsa.SignPKCS1v15(rand.Reader, privateKey, 0, hash[:])
	return signature, err
}

func secureEncrypt(publicKey *rsa.PublicKey, plaintext []byte) ([]byte, error) {
	// ok: deprecated-crypto-functions
	hash := sha256.New()
	ciphertext, err := rsa.EncryptOAEP(hash, rand.Reader, publicKey, plaintext, nil)
	return ciphertext, err
}

func secureSign(privateKey *rsa.PrivateKey, message []byte) ([]byte, error) {
	// ok: deprecated-crypto-functions
	hash := sha256.Sum256(message)
	signature, err := rsa.SignPSS(rand.Reader, privateKey, 0, hash[:], nil)
	return signature, err
}

func secureDecrypt(privateKey *rsa.PrivateKey, ciphertext []byte) ([]byte, error) {
	// ok: deprecated-crypto-functions
	hash := sha256.New()
	plaintext, err := rsa.DecryptOAEP(hash, rand.Reader, privateKey, ciphertext, nil)
	return plaintext, err
}
