package main

import (
	"bytes"
	"testing"
)

func TestCanonicalJSONIgnoresWhitespaceAndObjectKeyOrder(t *testing.T) {
	left, err := canonicalJSON([]byte(`{"package":"libz","version":"1.0.0","day":0}`))
	if err != nil { t.Fatal(err) }
	right, err := canonicalJSON([]byte(`{ "day": 0, "version": "1.0.0", "package": "libz" }`))
	if err != nil { t.Fatal(err) }
	if !bytes.Equal(left,right) { t.Fatalf("canonical values differ: %s != %s",left,right) }
}

func TestCanonicalJSONPreservesArrayOrderAndValues(t *testing.T) {
	left, err := canonicalJSON([]byte(`{"windows":[1,3]}`))
	if err != nil { t.Fatal(err) }
	right, err := canonicalJSON([]byte(`{"windows":[3,1]}`))
	if err != nil { t.Fatal(err) }
	if bytes.Equal(left,right) { t.Fatalf("different array values canonicalized alike: %s",left) }
}
