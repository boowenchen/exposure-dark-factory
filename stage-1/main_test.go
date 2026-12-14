package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestCanonicalJSONIgnoresWhitespaceAndObjectKeyOrder(t *testing.T) {
	left, err := canonicalJSON([]byte(`{"package":"libz","version":"1.0.0","day":0}`))
	if err != nil {
		t.Fatal(err)
	}
	right, err := canonicalJSON([]byte(`{ "day": 0, "version": "1.0.0", "package": "libz" }`))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(left, right) {
		t.Fatalf("canonical values differ: %s != %s", left, right)
	}
}

func TestWALReplayTruncatesIncompleteTailAndRestoresReplay(t *testing.T) {
	dir := t.TempDir()
	a, err := openApp(dir)
	if err != nil {
		t.Fatal(err)
	}
	reset := `{"teams":[],"deployments":[],"feed_token":"feed","scanner_token":"scan","ops_token":"ops"}`
	if got := requestApp(t, a, "POST", "/_test/reset", nil, reset); got.Code != http.StatusNoContent {
		t.Fatalf("reset: %d %s", got.Code, got.Body.String())
	}
	release := `{"package":"libz","version":"1.0.0","day":0}`
	h := http.Header{"Authorization": []string{"Bearer feed"}, "Idempotency-Key": []string{"key1"}}
	first := requestApp(t, a, "POST", "/releases", h, release)
	if first.Code != http.StatusCreated {
		t.Fatalf("release: %d %s", first.Code, first.Body.String())
	}
	firstBody := append([]byte(nil), first.Body.Bytes()...)
	walPath := filepath.Join(dir, "state.json.wal")
	validInfo, err := os.Stat(walPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.close(); err != nil {
		t.Fatal(err)
	}
	wal, err := os.OpenFile(walPath, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = wal.Write([]byte{0, 0, 0}); err == nil {
		err = wal.Sync()
	}
	_ = wal.Close()
	if err != nil {
		t.Fatal(err)
	}
	a, err = openApp(dir)
	if err != nil {
		t.Fatalf("recover torn WAL tail: %v", err)
	}
	t.Cleanup(func() { _ = a.close() })
	if _, ok := a.s.Releases["libz"]["1.0.0"]; !ok {
		t.Fatal("acknowledged release missing after replay")
	}
	st, err := os.Stat(walPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() != validInfo.Size() {
		t.Fatalf("torn tail was not truncated: got %d bytes, want %d", st.Size(), validInfo.Size())
	}
	got := requestApp(t, a, "POST", "/releases", h, release)
	if got.Code != first.Code || !bytes.Equal(got.Body.Bytes(), firstBody) {
		t.Fatalf("idempotent response changed after recovery: %d %s", got.Code, got.Body.String())
	}
}

func TestWALSnapshotCompactsAndReplaysFollowingRecords(t *testing.T) {
	dir := t.TempDir()
	a, err := openApp(dir)
	if err != nil {
		t.Fatal(err)
	}
	reset := `{"teams":[],"deployments":[],"feed_token":"feed","scanner_token":"scan","ops_token":"ops"}`
	if got := requestApp(t, a, "POST", "/_test/reset", nil, reset); got.Code != 204 {
		t.Fatalf("reset: %d", got.Code)
	}
	for i := 1; i <= 130; i++ {
		head := http.Header{"Authorization": []string{"Bearer feed"}, "Idempotency-Key": []string{fmt.Sprintf("k-%d", i)}}
		body := fmt.Sprintf(`{"package":"libz","version":"1.0.%d","day":0}`, i)
		if got := requestApp(t, a, "POST", "/releases", head, body); got.Code != 201 {
			t.Fatalf("release %d: %d %s", i, got.Code, got.Body.String())
		}
	}
	if err = a.close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var snapshot map[string]json.RawMessage
	if err = json.Unmarshal(b, &snapshot); err != nil {
		t.Fatal(err)
	}
	if _, ok := snapshot["sequence"]; !ok {
		t.Fatal("periodic state snapshot has no sequence envelope")
	}
	a, err = openApp(dir)
	if err != nil {
		t.Fatalf("open compacted WAL: %v", err)
	}
	t.Cleanup(func() { _ = a.close() })
	if len(a.s.Releases["libz"]) != 130 {
		t.Fatalf("replayed %d releases, want 130", len(a.s.Releases["libz"]))
	}
	if _, ok := a.s.Idempotency["role:feed\x00k-130"]; !ok {
		t.Fatal("idempotency record after snapshot was not recovered")
	}
}

func requestApp(t *testing.T, a *app, method, path string, header http.Header, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	if header != nil {
		r.Header = header.Clone()
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	return w
}

func TestCanonicalJSONPreservesArrayOrderAndValues(t *testing.T) {
	left, err := canonicalJSON([]byte(`{"windows":[1,3]}`))
	if err != nil {
		t.Fatal(err)
	}
	right, err := canonicalJSON([]byte(`{"windows":[3,1]}`))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(left, right) {
		t.Fatalf("different array values canonicalized alike: %s", left)
	}
}
