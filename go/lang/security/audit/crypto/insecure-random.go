package main

import (
	"crypto/rand"
	"fmt"
	mathrand "math/rand"
)

func insecureToken() string {
	// ruleid: insecure-random
	token := mathrand.Int63()
	return fmt.Sprintf("%d", token)
}

func insecureSessionID() int {
	// ruleid: insecure-random
	return mathrand.Intn(1000000)
}

func insecureKey() []byte {
	key := make([]byte, 32)
	// ruleid: insecure-random
	mathrand.Read(key)
	return key
}

func insecureRandomFloat() float64 {
	// ruleid: insecure-random
	return mathrand.Float64()
}

func secureToken() ([]byte, error) {
	// ok: insecure-random
	token := make([]byte, 32)
	_, err := rand.Read(token)
	return token, err
}

func secureRandomInt() (int, error) {
	// ok: insecure-random
	b := make([]byte, 4)
	_, err := rand.Read(b)
	if err != nil {
		return 0, err
	}
	return int(b[0])<<24 | int(b[1])<<16 | int(b[2])<<8 | int(b[3]), nil
}
