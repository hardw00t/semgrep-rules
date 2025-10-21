package main

import (
	"context"
	"net/http"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
)

type User struct {
	Username string
	Email    string
	Role     string
}

func vulnerableFindUser(w http.ResponseWriter, r *http.Request, collection *mongo.Collection) {
	// ruleid: nosql-injection-mongo
	username := r.URL.Query().Get("username")
	filter := bson.M{"username": username}
	var user User
	err := collection.FindOne(context.Background(), filter).Decode(&user)
	if err != nil {
		http.Error(w, "User not found", http.StatusNotFound)
		return
	}
}

func vulnerableUpdateUser(w http.ResponseWriter, r *http.Request, collection *mongo.Collection) {
	// ruleid: nosql-injection-mongo
	userID := r.FormValue("id")
	newEmail := r.FormValue("email")

	filter := bson.M{"_id": userID}
	update := bson.M{"$set": bson.M{"email": newEmail}}

	_, err := collection.UpdateOne(context.Background(), filter, update)
	if err != nil {
		http.Error(w, "Update failed", http.StatusInternalServerError)
		return
	}
}

func vulnerableDeleteUser(w http.ResponseWriter, r *http.Request, collection *mongo.Collection) {
	// ruleid: nosql-injection-mongo
	role := r.PostFormValue("role")
	filter := bson.M{"role": role}

	_, err := collection.DeleteMany(context.Background(), filter)
	if err != nil {
		http.Error(w, "Delete failed", http.StatusInternalServerError)
		return
	}
}

func vulnerableComplexQuery(w http.ResponseWriter, r *http.Request, collection *mongo.Collection) {
	// ruleid: nosql-injection-mongo
	searchTerm := r.URL.Query().Get("search")
	filter := bson.D{
		{"username", searchTerm},
		{"active", true},
	}

	cursor, err := collection.Find(context.Background(), filter)
	if err != nil {
		http.Error(w, "Search failed", http.StatusInternalServerError)
		return
	}
	defer cursor.Close(context.Background())
}

func secureFindUser(w http.ResponseWriter, r *http.Request, collection *mongo.Collection) {
	// ok: nosql-injection-mongo
	// Static query without user input
	filter := bson.M{"role": "admin"}
	var user User
	err := collection.FindOne(context.Background(), filter).Decode(&user)
	if err != nil {
		http.Error(w, "User not found", http.StatusNotFound)
		return
	}
}

func secureWithValidation(w http.ResponseWriter, r *http.Request, collection *mongo.Collection) {
	// ok: nosql-injection-mongo
	username := r.URL.Query().Get("username")

	// Validate input
	if !isValidUsername(username) {
		http.Error(w, "Invalid username", http.StatusBadRequest)
		return
	}

	// Use properly typed bson
	filter := bson.M{"username": username}
	var user User
	err := collection.FindOne(context.Background(), filter).Decode(&user)
	if err != nil {
		http.Error(w, "User not found", http.StatusNotFound)
		return
	}
}

func isValidUsername(username string) bool {
	// Implement proper validation
	return len(username) > 0 && len(username) < 50
}
