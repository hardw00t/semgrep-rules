package main

import (
	"crypto/subtle"
	"strings"
)

func vulnerableTokenCheck(userToken string, validToken string) bool {
	// ruleid: timing-attack-string-comparison
	return userToken == validToken
}

func vulnerablePasswordCheck(password string, hashedPassword string) bool {
	// ruleid: timing-attack-string-comparison
	if password == hashedPassword {
		return true
	}
	return false
}

func vulnerableAPIKeyValidation(apikey string, storedKey string) bool {
	// ruleid: timing-attack-string-comparison
	return apikey != storedKey
}

func vulnerableSecretComparison(secret1 string, secret2 string) bool {
	// ruleid: timing-attack-string-comparison
	return strings.Compare(secret1, secret2) == 0
}

func vulnerableSignatureCheck(signature []byte, expectedSignature []byte) bool {
	// This is also vulnerable but harder to detect with this simple rule
	return string(signature) == string(expectedSignature)
}

func secureTokenCheck(userToken string, validToken string) bool {
	// ok: timing-attack-string-comparison
	return subtle.ConstantTimeCompare([]byte(userToken), []byte(validToken)) == 1
}

func securePasswordCheck(password string, hashedPassword string) bool {
	// ok: timing-attack-string-comparison
	if subtle.ConstantTimeCompare([]byte(password), []byte(hashedPassword)) == 1 {
		return true
	}
	return false
}

func secureAPIKeyValidation(apikey string, storedKey string) bool {
	// ok: timing-attack-string-comparison
	return subtle.ConstantTimeCompare([]byte(apikey), []byte(storedKey)) != 1
}

func secureSignatureCheck(signature []byte, expectedSignature []byte) bool {
	// ok: timing-attack-string-comparison
	return subtle.ConstantTimeCompare(signature, expectedSignature) == 1
}

func normalStringComparison(name1 string, name2 string) bool {
	// ok: timing-attack-string-comparison
	return name1 == name2
}
