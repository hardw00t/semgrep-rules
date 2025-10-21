package main

import (
	"net/http"
	"net/url"
	"strings"
)

func vulnerableRedirect(w http.ResponseWriter, r *http.Request) {
	// ruleid: open-redirect
	redirectURL := r.URL.Query().Get("redirect")
	http.Redirect(w, r, redirectURL, http.StatusFound)
}

func vulnerableRedirectHeader(w http.ResponseWriter, r *http.Request) {
	// ruleid: open-redirect
	target := r.FormValue("target")
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusFound)
}

func vulnerablePostFormRedirect(w http.ResponseWriter, r *http.Request) {
	// ruleid: open-redirect
	nextPage := r.PostFormValue("next")
	http.Redirect(w, r, nextPage, http.StatusSeeOther)
}

func secureRedirectWithAllowlist(w http.ResponseWriter, r *http.Request) {
	// ok: open-redirect
	redirectURL := r.URL.Query().Get("redirect")

	allowedDomains := []string{"example.com", "trusted.com"}
	parsedURL, err := url.Parse(redirectURL)
	if err != nil {
		http.Error(w, "Invalid URL", http.StatusBadRequest)
		return
	}

	allowed := false
	for _, domain := range allowedDomains {
		if parsedURL.Host == domain {
			allowed = true
			break
		}
	}

	if !allowed {
		http.Error(w, "Untrusted redirect destination", http.StatusBadRequest)
		return
	}

	http.Redirect(w, r, redirectURL, http.StatusFound)
}

func secureRelativeRedirect(w http.ResponseWriter, r *http.Request) {
	// ok: open-redirect
	path := r.URL.Query().Get("path")

	// Only allow relative paths
	if strings.HasPrefix(path, "/") && !strings.HasPrefix(path, "//") {
		http.Redirect(w, r, path, http.StatusFound)
	} else {
		http.Error(w, "Invalid path", http.StatusBadRequest)
	}
}

func safeStaticRedirect(w http.ResponseWriter, r *http.Request) {
	// ok: open-redirect
	http.Redirect(w, r, "/dashboard", http.StatusFound)
}
