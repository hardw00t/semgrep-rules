package main

import (
	"encoding/gob"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

type User struct {
	Name  string
	Email string
	Role  string
}

func vulnerableDeserialize(w http.ResponseWriter, r *http.Request) {
	// ruleid: unsafe-gob-decoder
	decoder := gob.NewDecoder(r.Body)
	var data interface{}
	err := decoder.Decode(&data)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	fmt.Fprintf(w, "Data: %v", data)
}

func vulnerableDeserializeUser(w http.ResponseWriter, r *http.Request) {
	var user User
	// ruleid: unsafe-gob-decoder
	err := gob.NewDecoder(r.Body).Decode(&user)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	fmt.Fprintf(w, "User: %v", user)
}

func vulnerableFileUpload(w http.ResponseWriter, r *http.Request) {
	file, _, err := r.FormFile("data")
	if err != nil {
		http.Error(w, "File upload error", http.StatusBadRequest)
		return
	}
	defer file.Close()

	var data map[string]interface{}
	// ruleid: unsafe-gob-decoder
	decoder := gob.NewDecoder(file)
	err = decoder.Decode(&data)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	fmt.Fprintf(w, "Data: %v", data)
}

func secureJSONDeserialize(w http.ResponseWriter, r *http.Request) {
	// ok: unsafe-gob-decoder
	decoder := json.NewDecoder(r.Body)
	var user User
	err := decoder.Decode(&user)
	if err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}
	fmt.Fprintf(w, "User: %v", user)
}

func secureTrustedSource(r io.Reader) error {
	// ok: unsafe-gob-decoder - not from HTTP request
	decoder := gob.NewDecoder(r)
	var data User
	return decoder.Decode(&data)
}

func secureWithValidation(w http.ResponseWriter, r *http.Request) {
	var user User
	// ok: unsafe-gob-decoder
	decoder := json.NewDecoder(r.Body)
	err := decoder.Decode(&user)
	if err != nil {
		http.Error(w, "Invalid data", http.StatusBadRequest)
		return
	}

	// Validate the deserialized data
	if user.Role != "admin" && user.Role != "user" && user.Role != "guest" {
		http.Error(w, "Invalid role", http.StatusBadRequest)
		return
	}

	fmt.Fprintf(w, "User: %v", user)
}
