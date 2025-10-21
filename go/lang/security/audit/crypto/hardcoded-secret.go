package main

import (
	"fmt"
	"os"
)

// ruleid: hardcoded-secret
const apiKey = "EXAMPLE_API_KEY_1234567890_NOT_REAL"

// ruleid: hardcoded-secret
const databasePassword = "MyS3cr3tP@ssw0rd"

// ruleid: hardcoded-secret
var jwtSecret = "super-secret-jwt-key-12345"

func connectToDatabase() {
	// ruleid: hardcoded-secret
	password := "hardcoded_db_password_123"
	fmt.Println("Connecting with password:", password)
}

func authenticateAPI() {
	// ruleid: hardcoded-secret
	token := "EXAMPLE_TOKEN_1234567890abcdefghijklmnop"
	fmt.Println("Using token:", token)
}

func awsCredentials() {
	// ruleid: hardcoded-secret
	accessKey := "EXAMPLE_AWS_ACCESS_KEY_ID_12345"
	// ruleid: hardcoded-secret
	secretKey := "EXAMPLE_AWS_SECRET_ACCESS_KEY_ABCDEF123456"
	fmt.Println(accessKey, secretKey)
}

// ok: hardcoded-secret
const applicationName = "MyApplication"

// ok: hardcoded-secret
const version = "1.0.0"

func secureAPIKey() {
	// ok: hardcoded-secret
	apiKey := os.Getenv("API_KEY")
	if apiKey == "" {
		panic("API_KEY environment variable not set")
	}
	fmt.Println("Using API key from environment")
}

func securePassword() {
	// ok: hardcoded-secret
	password := os.Getenv("DATABASE_PASSWORD")
	fmt.Println("Connecting with password from env")
}

func secureToken() {
	// ok: hardcoded-secret
	token := readFromConfig("jwt_secret")
	fmt.Println("Using token:", token)
}

func readFromConfig(key string) string {
	return ""
}

// ok: hardcoded-secret - placeholder values
const examplePassword = "your-password-here"

// ok: hardcoded-secret - test value
const testPassword = "test"
