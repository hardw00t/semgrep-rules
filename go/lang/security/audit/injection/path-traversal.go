package main

import (
	"fmt"
	"io/ioutil"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

func vulnerableFileRead(w http.ResponseWriter, r *http.Request) {
	// ruleid: path-traversal
	filename := r.URL.Query().Get("file")
	data, err := ioutil.ReadFile(filename)
	if err != nil {
		http.Error(w, "File not found", http.StatusNotFound)
		return
	}
	w.Write(data)
}

func vulnerableFileOpen(w http.ResponseWriter, r *http.Request) {
	// ruleid: path-traversal
	path := r.FormValue("path")
	file, err := os.Open(path)
	if err != nil {
		http.Error(w, "Cannot open file", http.StatusInternalServerError)
		return
	}
	defer file.Close()
}

func vulnerableFileWrite(w http.ResponseWriter, r *http.Request) {
	// ruleid: path-traversal
	filename := r.PostFormValue("filename")
	content := []byte("some data")
	err := ioutil.WriteFile(filename, content, 0644)
	if err != nil {
		http.Error(w, "Cannot write file", http.StatusInternalServerError)
		return
	}
}

func vulnerableFileDelete(w http.ResponseWriter, r *http.Request) {
	// ruleid: path-traversal
	path := r.URL.Query().Get("delete")
	err := os.Remove(path)
	if err != nil {
		http.Error(w, "Cannot delete file", http.StatusInternalServerError)
		return
	}
}

func vulnerableDirectoryCreation(w http.ResponseWriter, r *http.Request) {
	// ruleid: path-traversal
	dirPath := r.FormValue("dir")
	err := os.MkdirAll(dirPath, 0755)
	if err != nil {
		http.Error(w, "Cannot create directory", http.StatusInternalServerError)
		return
	}
}

func secureFileReadWithClean(w http.ResponseWriter, r *http.Request) {
	// ok: path-traversal
	filename := r.URL.Query().Get("file")
	cleanPath := filepath.Clean(filename)

	// Validate the path is within allowed directory
	allowedDir := "/var/www/uploads"
	fullPath := filepath.Join(allowedDir, cleanPath)

	if !strings.HasPrefix(fullPath, allowedDir) {
		http.Error(w, "Invalid path", http.StatusBadRequest)
		return
	}

	data, err := ioutil.ReadFile(fullPath)
	if err != nil {
		http.Error(w, "File not found", http.StatusNotFound)
		return
	}
	w.Write(data)
}

func secureFileReadWithBase(w http.ResponseWriter, r *http.Request) {
	// ok: path-traversal
	filename := r.URL.Query().Get("file")
	baseName := filepath.Base(filename)

	allowedDir := "/var/www/uploads"
	fullPath := filepath.Join(allowedDir, baseName)

	data, err := ioutil.ReadFile(fullPath)
	if err != nil {
		http.Error(w, "File not found", http.StatusNotFound)
		return
	}
	w.Write(data)
}

func secureWithAllowlist(w http.ResponseWriter, r *http.Request) {
	// ok: path-traversal
	fileID := r.URL.Query().Get("id")

	allowedFiles := map[string]string{
		"doc1": "/var/www/files/document1.pdf",
		"doc2": "/var/www/files/document2.pdf",
	}

	filePath, exists := allowedFiles[fileID]
	if !exists {
		http.Error(w, "File not found", http.StatusNotFound)
		return
	}

	data, err := ioutil.ReadFile(filePath)
	if err != nil {
		http.Error(w, "Cannot read file", http.StatusInternalServerError)
		return
	}
	w.Write(data)
}

func secureStaticPath(w http.ResponseWriter, r *http.Request) {
	// ok: path-traversal
	staticPath := "/var/www/static/logo.png"
	data, err := ioutil.ReadFile(staticPath)
	if err != nil {
		http.Error(w, "File not found", http.StatusNotFound)
		return
	}
	w.Write(data)
}

func exampleAttack() {
	// Example of path traversal attack:
	// User provides: ../../../../etc/passwd
	// This could read: /etc/passwd
	fmt.Println("Attack example: ../../../../etc/passwd")
}
