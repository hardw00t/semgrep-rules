package main

import (
	"encoding/xml"
	"io"
	"strings"
)

type Person struct {
	Name string `xml:"name"`
	Age  int    `xml:"age"`
}

func vulnerableUnmarshal(data []byte) error {
	var person Person
	// ruleid: xxe-injection
	err := xml.Unmarshal(data, &person)
	return err
}

func vulnerableDecoder(r io.Reader) error {
	// ruleid: xxe-injection
	decoder := xml.NewDecoder(r)
	var person Person
	err := decoder.Decode(&person)
	return err
}

func secureDecoder(r io.Reader) error {
	// ok: xxe-injection
	decoder := xml.NewDecoder(r)
	decoder.Entity = xml.HTMLEntity
	var person Person
	err := decoder.Decode(&person)
	return err
}

func secureDecoderEmpty(r io.Reader) error {
	// ok: xxe-injection
	decoder := xml.NewDecoder(r)
	decoder.Entity = make(map[string]string)
	var person Person
	err := decoder.Decode(&person)
	return err
}

func exampleUsage() {
	xmlData := `<?xml version="1.0"?>
		<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
		<person><name>&xxe;</name><age>30</age></person>`

	reader := strings.NewReader(xmlData)
	vulnerableDecoder(reader)
}
