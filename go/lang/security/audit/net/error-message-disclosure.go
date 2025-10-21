package main

import (
	"database/sql"
	"fmt"
	"log"
	"net/http"
)

func vulnerableHandler(w http.ResponseWriter, r *http.Request) {
	db, err := sql.Open("postgres", "connection_string")
	if err != nil {
		// ruleid: error-message-disclosure
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer db.Close()
}

func vulnerableFprintf(w http.ResponseWriter, r *http.Request) {
	err := someOperation()
	if err != nil {
		// ruleid: error-message-disclosure
		fmt.Fprintf(w, "Error: %s", err.Error())
		return
	}
}

func vulnerableWrite(w http.ResponseWriter, r *http.Request) {
	err := anotherOperation()
	if err != nil {
		// ruleid: error-message-disclosure
		w.Write([]byte(err.Error()))
		return
	}
}

func vulnerableIndirect(w http.ResponseWriter, r *http.Request) {
	err := someOperation()
	if err != nil {
		// ruleid: error-message-disclosure
		msg := err.Error()
		w.Write([]byte(msg))
		return
	}
}

func secureHandler(w http.ResponseWriter, r *http.Request) {
	db, err := sql.Open("postgres", "connection_string")
	if err != nil {
		// ok: error-message-disclosure
		log.Printf("Database connection error: %v", err)
		http.Error(w, "An internal error occurred. Please try again later.", http.StatusInternalServerError)
		return
	}
	defer db.Close()
}

func secureHandlerWithLogging(w http.ResponseWriter, r *http.Request) {
	err := someOperation()
	if err != nil {
		// ok: error-message-disclosure
		log.Printf("Operation failed: %v", err)
		http.Error(w, "Operation failed. Please contact support.", http.StatusInternalServerError)
		return
	}
}

func secureGenericError(w http.ResponseWriter, r *http.Request) {
	err := anotherOperation()
	if err != nil {
		// ok: error-message-disclosure
		log.Println(err)
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte("An error occurred"))
		return
	}
}

func someOperation() error {
	return fmt.Errorf("internal error: /etc/passwd not found")
}

func anotherOperation() error {
	return fmt.Errorf("SQL error: syntax error near 'SELECT * FROM users'")
}
