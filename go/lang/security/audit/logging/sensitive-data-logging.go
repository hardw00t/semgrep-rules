package main

import (
	"fmt"
	"log"
)

func vulnerablePasswordLog(username, password string) {
	// ruleid: sensitive-data-logging
	log.Printf("User login attempt: username=%s, password=%s", username, password)
}

func vulnerableTokenLog(token string) {
	// ruleid: sensitive-data-logging
	log.Println("API token:", token)
}

func vulnerableAPIKeyLog(apiKey string) {
	// ruleid: sensitive-data-logging
	fmt.Printf("Using API key: %s\n", apiKey)
}

func vulnerableSecretLog(secret string) {
	// ruleid: sensitive-data-logging
	log.Print("Secret value: ", secret)
}

func vulnerableCredentialLog(username, credential string) {
	// ruleid: sensitive-data-logging
	fmt.Println("Credential for user", username, "is", credential)
}

func vulnerableCreditCardLog(cardNumber string) {
	// ruleid: sensitive-data-logging
	log.Printf("Processing payment for card: %s", cardNumber)
}

func vulnerableSSNLog(ssn string) {
	// ruleid: sensitive-data-logging
	fmt.Printf("SSN: %s", ssn)
}

func vulnerablePrivateKeyLog(privateKey string) {
	// ruleid: sensitive-data-logging
	log.Println("Private key:", privateKey)
}

func secureLoginLog(username string) {
	// ok: sensitive-data-logging
	log.Printf("User login attempt: username=%s", username)
}

func secureTokenLog() {
	// ok: sensitive-data-logging
	log.Println("API token validated successfully")
}

func secureAPIKeyLog() {
	// ok: sensitive-data-logging
	fmt.Println("API key loaded from environment")
}

func securePasswordLog(username string) {
	// ok: sensitive-data-logging
	log.Printf("Password updated for user: %s", username)
}

func secureCredentialLog(username string) {
	// ok: sensitive-data-logging
	log.Printf("Credential validated for user: %s", username)
}

func secureCreditCardLog(last4Digits string) {
	// ok: sensitive-data-logging
	log.Printf("Processing payment for card ending in: %s", last4Digits)
}

func secureErrorLog(err error) {
	// ok: sensitive-data-logging
	log.Printf("Error occurred: %v", err)
}

func redactSensitiveData(data string) string {
	if len(data) <= 4 {
		return "****"
	}
	return "****" + data[len(data)-4:]
}

func secureLogWithRedaction(cardNumber string) {
	// ok: sensitive-data-logging
	redactedCard := redactSensitiveData(cardNumber)
	log.Printf("Processing payment for card: %s", redactedCard)
}
