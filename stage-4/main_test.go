package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"exposure/policy"
)

func TestViaRootlessCycleSerializesEmptyArrays(t *testing.T) {
	a := &app{s: emptyState()}
	a.s.ReleaseRecords = []releaseRecord{
		{PackageKey: "wren/x", Version: "1.0.0", Requires: []requirementBody{{Package: "y"}}},
		{PackageKey: "wren/y", Version: "1.0.0", Requires: []requirementBody{{Package: "x"}}},
	}
	byPackage := map[string][]releaseRecord{}
	for _, rel := range a.s.ReleaseRecords {
		byPackage[rel.PackageKey] = append(byPackage[rel.PackageKey], rel)
	}
	paths := a.viaMapFor(map[string]string{"wren/x": "1.0.0", "wren/y": "1.0.0"}, byPackage)
	for _, pkg := range []string{"wren/x", "wren/y"} {
		encoded, err := json.Marshal(paths[pkg])
		if err != nil {
			t.Fatal(err)
		}
		if string(encoded) != "[]" {
			t.Fatalf("via for %s = %s; want []", pkg, encoded)
		}
	}
}

func TestSummaryTimelineMatchesReferenceAcrossHistory(t *testing.T) {
	criticality := func(v int) *int { return &v }
	closedAt := 6
	exploitAt := 4
	a := &app{s: emptyState()}
	a.s.Highest = 8
	a.s.Deployments["d1"] = &deployment{ID: "d1", Criticality: 4}
	a.s.Deployments["d2"] = &deployment{ID: "d2", Criticality: 1}
	a.s.InitialDeployments["d1"] = deploymentSnapshot{Criticality: 2}
	a.s.InitialDeployments["d2"] = deploymentSnapshot{Criticality: 4}
	a.s.Advisories["A1"] = &advisory{ID: "A1", Severity: 75, Exploited: &exploitAt}
	a.s.Advisories["A2"] = &advisory{ID: "A2", Severity: 90}
	a.s.ExposureHistory = []exposure{
		{DeploymentID: "d1", AdvisoryID: "A1", OpenedDay: 1, FixBy: 2, ClosedDay: &closedAt},
		{DeploymentID: "d2", AdvisoryID: "A2", OpenedDay: 2, FixBy: 9},
	}
	a.s.Exposures["d2/A2"] = exposure{DeploymentID: "d2", AdvisoryID: "A2", OpenedDay: 2, FixBy: 9}
	a.s.Changes = []changeRecord{
		{DeploymentID: "d1", Day: 3, Criticality: criticality(3)},
		{DeploymentID: "d1", Day: 3, Criticality: criticality(4)},
		{DeploymentID: "d2", Day: 4, Criticality: criticality(1)},
	}

	for day := 0; day <= a.s.Highest; day++ {
		views := a.deploymentViewsAt(day)
		want := summaryTotals{}
		for _, e := range a.exposuresAt(day) {
			adv := a.s.Advisories[e.AdvisoryID]
			dep := views[e.DeploymentID]
			if day > e.FixBy {
				want.Overdue++
			}
			if adv.Exploited != nil && *adv.Exploited <= day {
				want.Exploited++
			}
			weight := dep.Criticality * adv.Severity
			if adv.Exploited != nil && *adv.Exploited <= day {
				weight *= 10
			}
			if day > e.FixBy {
				weight *= 5
			}
			want.Risk += weight
			want.Open++
		}
		if got := a.summaryAtDay(day); got != want {
			t.Fatalf("summary day %d = %+v, want %+v", day, got, want)
		}
	}
}

func TestStage3ExportImportPreservesAsOfHistory(t *testing.T) {
	dir := t.TempDir()
	a, err := openApp(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.close() })
	reset := `{"teams":[{"team_id":"t1","token":"teamtoken"}],"deployments":[{"deployment_id":"d1","team_id":"t1","criticality":2,"windows":[0,1,2,3,4,5,6]}],"feed_token":"feedtoken","scanner_token":"scantoken","ops_token":"opstoken"}`
	if got := requestApp(t, a, "POST", "/_test/reset", nil, reset); got.Code != 204 {
		t.Fatalf("reset: %d %s", got.Code, got.Body.String())
	}
	feed := http.Header{"Authorization": []string{"Bearer feedtoken"}}
	scanner := http.Header{"Authorization": []string{"Bearer scantoken"}}
	ops := http.Header{"Authorization": []string{"Bearer opstoken"}}
	post := func(path, key, body string, headers http.Header) {
		t.Helper()
		h := headers.Clone()
		h.Set("Idempotency-Key", key)
		if got := requestApp(t, a, "POST", path, h, body); got.Code < 200 || got.Code >= 300 {
			t.Fatalf("POST %s: %d %s", path, got.Code, got.Body.String())
		}
	}
	post("/releases", "rel-a", `{"ecosystem":"heron","package":"libz","version":"1.0.0","day":0}`, feed)
	post("/releases", "rel-b", `{"ecosystem":"heron","package":"libz","version":"1.1.0","day":0}`, feed)
	post("/advisories", "adv-a", `{"ecosystem":"heron","advisory_id":"A1","package":"libz","ranges":[{"introduced":null,"fixed":"1.1.0"}],"severity":75,"likelihood":100,"day":1}`, feed)
	post("/deployments/d1/scans", "scan-a", `{"day":2,"packages":[{"ecosystem":"heron","package":"libz","version":"1.0.0"}]}`, scanner)
	post("/deployments/d1/scans", "scan-b", `{"day":5,"packages":[{"ecosystem":"heron","package":"libz","version":"1.1.0"}]}`, scanner)

	before := make([][]byte, 6)
	for day := 0; day <= 5; day++ {
		before[day] = append([]byte(nil), requestApp(t, a, "GET", fmt.Sprintf("/summary?as_of=%d", day), ops, "").Body.Bytes()...)
	}
	exported := requestApp(t, a, "GET", "/_test/export", nil, "")
	if exported.Code != 200 {
		t.Fatalf("export: %d %s", exported.Code, exported.Body.String())
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(exported.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	if string(document["schema_version"]) != "4" {
		t.Fatalf("export schema_version = %s, want 4", document["schema_version"])
	}
	if got := requestApp(t, a, "POST", "/_test/import", nil, exported.Body.String()); got.Code != 204 {
		t.Fatalf("import: %d %s", got.Code, got.Body.String())
	}
	for day := 0; day <= 5; day++ {
		got := requestApp(t, a, "GET", fmt.Sprintf("/summary?as_of=%d", day), ops, "")
		if got.Code != 200 || !bytes.Equal(got.Body.Bytes(), before[day]) {
			t.Fatalf("summary after round trip on day %d: %d %s; want 200 %s", day, got.Code, got.Body.String(), before[day])
		}
	}
	exportedAgain := requestApp(t, a, "GET", "/_test/export", nil, "")
	if !bytes.Equal(exportedAgain.Body.Bytes(), exported.Body.Bytes()) {
		t.Fatal("stage-3 export changed after import round trip")
	}
	if err := a.close(); err != nil {
		t.Fatal(err)
	}
	a = nil
	a, err = openApp(dir)
	if err != nil {
		t.Fatal(err)
	}
	exportedAfterRestart := requestApp(t, a, "GET", "/_test/export", nil, "")
	if !bytes.Equal(exportedAfterRestart.Body.Bytes(), exported.Body.Bytes()) {
		t.Fatal("stage-3 export changed after restart")
	}

	// A legacy stage-1/2 document has no stage-3 marker or release records. Its as_of
	// history is not portable, so imported reads must start at the snapshot's highest day.
	delete(document, "schema_version")
	delete(document, "release_records")
	legacy, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if got := requestApp(t, a, "POST", "/_test/import", nil, string(legacy)); got.Code != 204 {
		t.Fatalf("legacy import: %d %s", got.Code, got.Body.String())
	}
	if got := requestApp(t, a, "GET", "/summary?as_of=4", ops, ""); got.Code != 422 {
		t.Fatalf("legacy import as_of below highest = %d %s; want 422", got.Code, got.Body.String())
	}
}

func BenchmarkCreateAdvisoryWithExposureHistory(b *testing.B) {
	a := &app{s: emptyState()}
	a.s.Highest = 1000
	for i := 0; i < 300; i++ {
		id := fmt.Sprintf("d%03d", i)
		a.s.Deployments[id] = &deployment{ID: id, Packages: map[string]string{"plain/libz": "2.0.0"}}
	}
	closed := 10
	a.s.ExposureHistory = make([]exposure, 100000)
	for i := range a.s.ExposureHistory {
		a.s.ExposureHistory[i] = exposure{DeploymentID: "d000", AdvisoryID: fmt.Sprintf("old-%d", i), OpenedDay: 0, FixBy: 30, ClosedDay: &closed}
	}
	body := []byte(`{"advisory_id":"NEW","package":"libz","ranges":[{"introduced":null,"fixed":"1.0.0"}],"severity":75,"likelihood":100,"day":1000}`)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var id string
		if i == 0 {
			id = "NEW"
		} else {
			id = fmt.Sprintf("N%d", i)
		}
		request := bytes.Replace(body, []byte(`"NEW"`), []byte(fmt.Sprintf(`%q`, id)), 1)
		w := httptest.NewRecorder()
		a.createAdvisory(w, request)
		if w.Code != 201 {
			b.Fatalf("create advisory: %d %s", w.Code, w.Body.String())
		}
	}
}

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
	if _, ok := a.s.Releases[packageKey("plain", "libz")]["1.0.0"]; !ok {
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
	for i := 1; i <= 65; i++ {
		head := http.Header{"Authorization": []string{"Bearer feed"}, "Idempotency-Key": []string{fmt.Sprintf("k-%d", i)}}
		body := fmt.Sprintf(`{"package":"libz","version":"1.0.%d","day":0}`, i)
		if got := requestApp(t, a, "POST", "/releases", head, body); got.Code != 201 {
			t.Fatalf("release %d: %d %s", i, got.Code, got.Body.String())
		}
	}
	if err := a.snapshotAndTruncate(); err != nil {
		t.Fatalf("write checkpoint: %v", err)
	}
	for i := 66; i <= 130; i++ {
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
	if len(a.s.Releases[packageKey("plain", "libz")]) != 130 {
		t.Fatalf("replayed %d releases, want 130", len(a.s.Releases[packageKey("plain", "libz")]))
	}
	if _, ok := a.s.Idempotency["role:feed\x00k-130"]; !ok {
		t.Fatal("idempotency record after snapshot was not recovered")
	}
}

func TestCompactionThresholdDefaultsAndOverrides(t *testing.T) {
	keys := []string{"WAL_COMPACT_BYTES", "WAL_COMPACT_OPS", "WAL_COMPACT_MIN_INTERVAL"}
	for _, key := range keys {
		key := key
		value, existed := os.LookupEnv(key)
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if existed {
				_ = os.Setenv(key, value)
			} else {
				_ = os.Unsetenv(key)
			}
		})
	}
	bytesLimit, opsLimit, interval, err := compactionThresholds()
	if err != nil {
		t.Fatal(err)
	}
	if bytesLimit != 3<<20 || opsLimit != 8192 || interval != 20*time.Second {
		t.Fatalf("defaults = (%d, %d, %s), want (3 MiB, 8192, 20s)", bytesLimit, opsLimit, interval)
	}
	t.Setenv("WAL_COMPACT_BYTES", "4194304")
	t.Setenv("WAL_COMPACT_OPS", "9000")
	t.Setenv("WAL_COMPACT_MIN_INTERVAL", "1500ms")
	bytesLimit, opsLimit, interval, err = compactionThresholds()
	if err != nil {
		t.Fatal(err)
	}
	if bytesLimit != 4<<20 || opsLimit != 9000 || interval != 1500*time.Millisecond {
		t.Fatalf("overrides = (%d, %d, %s), want (4 MiB, 9000, 1.5s)", bytesLimit, opsLimit, interval)
	}
}

func TestCloneStoredStateIsIndependentOfLiveState(t *testing.T) {
	from, closed := 4, 9
	introduced := "1.2.0"
	window := []int{2, 5}
	s := emptyState()
	s.Deployments["d1"] = &deployment{ID: "d1", Packages: map[string]string{"plain:libz": "1.2.0"}, Windows: []int{1}, LastScan: &from}
	s.ReleaseRecords = []releaseRecord{{PackageKey: "plain:app", Version: "1.0.0", Requires: []requirementBody{{Package: "app", Range: requirementRange{Introduced: &introduced}}}}}
	s.Advisories["A1"] = &advisory{ID: "A1", RangeJSON: []rangeJSON{{Introduced: &introduced}}, Amendments: []amendmentRecord{{Ranges: []rangeJSON{{Fixed: &introduced}}}}}
	s.Exposures["d1/A1"] = exposure{DeploymentID: "d1", AdvisoryID: "A1", ClosedDay: &closed}
	s.ExposureHistory = []exposure{{DeploymentID: "d1", AdvisoryID: "A1", AcceptedUntil: &closed}}
	s.Scans = []scanRecord{{DeploymentID: "d1", Packages: map[string]string{"plain:libz": "1.2.0"}}}
	s.Changes = []changeRecord{{DeploymentID: "d1", Windows: &window}}
	s.Plans["4"] = json.RawMessage(`{"plan":{"day":4}}`)
	s.Idempotency["k"] = idemRecord{Body: []byte(`{"ok":true}`)}

	copy := cloneStoredState(s)
	s.Deployments["d1"].Packages["plain:libz"] = "2.0.0"
	*s.Deployments["d1"].LastScan = 7
	*s.ReleaseRecords[0].Requires[0].Range.Introduced = "2.0.0"
	*s.Advisories["A1"].RangeJSON[0].Introduced = "2.0.0"
	*s.Advisories["A1"].Amendments[0].Ranges[0].Fixed = "2.0.0"
	*s.Exposures["d1/A1"].ClosedDay = 12
	*s.ExposureHistory[0].AcceptedUntil = 12
	s.Scans[0].Packages["plain:libz"] = "2.0.0"
	(*s.Changes[0].Windows)[0] = 8
	s.Plans["4"][0] = '['
	s.Idempotency["k"].Body[0] = '['

	if copy.Deployments["d1"].Packages["plain:libz"] != "1.2.0" || *copy.Deployments["d1"].LastScan != 4 || *copy.ReleaseRecords[0].Requires[0].Range.Introduced != "1.2.0" || *copy.Advisories["A1"].RangeJSON[0].Introduced != "1.2.0" || *copy.Advisories["A1"].Amendments[0].Ranges[0].Fixed != "1.2.0" || *copy.Exposures["d1/A1"].ClosedDay != 9 || *copy.ExposureHistory[0].AcceptedUntil != 9 || copy.Scans[0].Packages["plain:libz"] != "1.2.0" || (*copy.Changes[0].Windows)[0] != 2 || string(copy.Plans["4"]) != `{"plan":{"day":4}}` || string(copy.Idempotency["k"].Body) != `{"ok":true}` {
		t.Fatal("snapshot copy shares mutable maps, slices, or pointers with live state")
	}
}

func TestBackgroundWALCompactionKeepsSnapshotAndSuffixRecoverable(t *testing.T) {
	t.Setenv("WAL_COMPACT_BYTES", "1")
	t.Setenv("WAL_COMPACT_OPS", "100000")
	dir := t.TempDir()
	a, err := openApp(dir)
	if err != nil {
		t.Fatal(err)
	}
	reset := `{"teams":[],"deployments":[],"feed_token":"feed","scanner_token":"scan","ops_token":"ops"}`
	if got := requestApp(t, a, "POST", "/_test/reset", nil, reset); got.Code != http.StatusNoContent {
		t.Fatalf("reset: %d %s", got.Code, got.Body.String())
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		a.mu.RLock()
		compacted := a.snapshotSeq >= 1
		a.mu.RUnlock()
		if compacted {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	a.mu.RLock()
	compacted := a.snapshotSeq >= 1
	a.mu.RUnlock()
	if !compacted {
		t.Fatal("background compactor did not install a snapshot")
	}
	header := http.Header{"Authorization": []string{"Bearer feed"}, "Idempotency-Key": []string{"suffix"}}
	if got := requestApp(t, a, "POST", "/releases", header, `{"package":"libz","version":"1.0.0","day":0}`); got.Code != http.StatusCreated {
		t.Fatalf("release after compaction: %d %s", got.Code, got.Body.String())
	}
	if err = a.close(); err != nil {
		t.Fatal(err)
	}
	b, err := openApp(dir)
	if err != nil {
		t.Fatalf("restart after background compaction: %v", err)
	}
	t.Cleanup(func() { _ = b.close() })
	if _, ok := b.s.Releases[packageKey("plain", "libz")]["1.0.0"]; !ok {
		t.Fatal("WAL suffix accepted after snapshot was not replayed")
	}
	if _, ok := b.s.Idempotency["role:feed\x00suffix"]; !ok {
		t.Fatal("WAL suffix idempotency record was not replayed")
	}
}

func TestLateFirstPackageScanIndexesAcceptedSuccessors(t *testing.T) {
	a := &app{s: emptyState()}
	lastScan := 24
	a.s.Highest = 24
	a.s.MomentSequence = 3
	a.s.Deployments["d"] = &deployment{ID: "d", TeamID: "team", Criticality: 1, Windows: []int{0}, Packages: map[string]string{}, LastScan: &lastScan}
	a.s.Releases[packageKey("plain", "libz")] = map[string]int{"1.0.0": 0}
	for i, day := range []int{17, 18, 24} {
		a.s.Scans = append(a.s.Scans, scanRecord{DeploymentID: "d", Day: day, Sequence: uint64(i + 1), Packages: map[string]string{}})
	}
	a.rebuildHistoryIndexes()
	w := httptest.NewRecorder()
	a.scan(w, []byte(`{"day":16,"packages":[{"ecosystem":"plain","package":"libz","version":"1.0.0"}]}`), "d")
	if w.Code != http.StatusOK {
		t.Fatalf("late scan: %d %s", w.Code, w.Body.String())
	}
	indexes := a.scansByPackage[deploymentPackageKey{deployment: "d", packageKey: packageKey("plain", "libz")}]
	if len(indexes) != 4 {
		t.Fatalf("package index has %d scans, want newly earlier scan plus all 3 accepted successors", len(indexes))
	}
	want := []int{16, 17, 18, 24}
	for i, index := range indexes {
		if day := a.s.Scans[index].Day; day != want[i] {
			t.Fatalf("package index day[%d]=%d, want %d", i, day, want[i])
		}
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

func TestStage4AcceptancesWithdrawalAndLateExploit(t *testing.T) {
	a, err := openApp(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.close() })
	reset := `{"teams":[{"team_id":"t1","token":"team"}],"deployments":[{"deployment_id":"d1","team_id":"t1","criticality":2,"windows":[0,1,2,3,4,5,6]}],"feed_token":"feed","scanner_token":"scan","ops_token":"ops"}`
	if got := requestApp(t, a, "POST", "/_test/reset", nil, reset); got.Code != 204 {
		t.Fatalf("reset: %d %s", got.Code, got.Body.String())
	}
	post := func(path, key, body, token string, status int) *httptest.ResponseRecorder {
		h := http.Header{"Authorization": []string{"Bearer " + token}, "Idempotency-Key": []string{key}}
		got := requestApp(t, a, "POST", path, h, body)
		if got.Code != status {
			t.Fatalf("POST %s = %d %s; want %d", path, got.Code, got.Body.String(), status)
		}
		return got
	}
	post("/releases", "r1", `{"package":"libz","version":"1.0.0","day":0}`, "feed", 201)
	post("/advisories", "a1", `{"advisory_id":"A1","package":"libz","ranges":[{"introduced":null,"fixed":"1.1.0"}],"severity":50,"likelihood":10,"day":0}`, "feed", 201)
	post("/deployments/d1/scans", "s1", `{"day":0,"packages":[{"package":"libz","version":"1.0.0"}]}`, "scan", 200)
	accepted := post("/acceptances", "ac1", `{"deployment_id":"d1","advisory_id":"A1","until":20,"day":1}`, "team", 201)
	if !strings.Contains(accepted.Body.String(), `"from":1`) {
		t.Fatalf("acceptance response: %s", accepted.Body.String())
	}
	ops := http.Header{"Authorization": []string{"Bearer ops"}}
	exposures := requestApp(t, a, "GET", "/exposures", ops, "")
	if exposures.Code != 200 || !strings.Contains(exposures.Body.String(), `"accepted_until":20`) {
		t.Fatalf("accepted exposure: %d %s", exposures.Code, exposures.Body.String())
	}
	summary := requestApp(t, a, "GET", "/summary", ops, "")
	if summary.Code != 200 || !strings.Contains(summary.Body.String(), `"risk":0`) {
		t.Fatalf("accepted summary: %d %s", summary.Code, summary.Body.String())
	}
	post("/advisories/A1/exploited", "x1", `{"day":2,"since":1}`, "feed", 200)
	post("/advisories/A1/withdrawal", "w1", `{"day":3}`, "feed", 200)
	if got := requestApp(t, a, "GET", "/exposures", ops, ""); got.Code != 200 || !strings.Contains(got.Body.String(), `"exposures":[]`) {
		t.Fatalf("withdrawn exposure: %d %s", got.Code, got.Body.String())
	}
	post("/advisories/A1/exploited", "x2", `{"day":4}`, "feed", 409)
	exported := requestApp(t, a, "GET", "/_test/export", nil, "")
	if exported.Code != 200 {
		t.Fatalf("export: %d %s", exported.Code, exported.Body.String())
	}
	if got := requestApp(t, a, "POST", "/_test/import", nil, exported.Body.String()); got.Code != 204 {
		t.Fatalf("stage-4 import: %d %s", got.Code, got.Body.String())
	}
}

func TestKnownCutoffExcludesFlagAcceptedAfterBoundary(t *testing.T) {
	a, err := openApp(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.close() })
	reset := `{"teams":[{"team_id":"t1","token":"team"}],"deployments":[{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0,1,2,3,4,5,6]}],"feed_token":"feed","scanner_token":"scan","ops_token":"ops"}`
	if got := requestApp(t, a, "POST", "/_test/reset", nil, reset); got.Code != 204 {
		t.Fatalf("reset: %d %s", got.Code, got.Body.String())
	}
	post := func(path, key, body, token string, status int) {
		t.Helper()
		h := http.Header{"Authorization": []string{"Bearer " + token}, "Idempotency-Key": []string{key}}
		if got := requestApp(t, a, "POST", path, h, body); got.Code != status {
			t.Fatalf("POST %s = %d %s; want %d", path, got.Code, got.Body.String(), status)
		}
	}
	post("/releases", "r1", `{"package":"libz","version":"1.0.0","day":0}`, "feed", 201)
	post("/releases", "r2", `{"package":"libz","version":"1.1.0","day":0}`, "feed", 201)
	post("/releases", "r3", `{"package":"libz","version":"1.2.0","day":0}`, "feed", 201)
	post("/advisories", "a1", `{"advisory_id":"A1","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"1.2.0"}],"severity":50,"likelihood":10,"day":0}`, "feed", 201)
	post("/deployments/d1/scans", "s1", `{"day":1,"packages":[{"package":"libz","version":"1.0.0"}]}`, "scan", 200)
	post("/releases", "r4", `{"package":"pad","version":"1.0.0","day":5}`, "feed", 201)
	post("/advisories/A1/exploited", "x1", `{"day":6,"since":4}`, "feed", 200)
	ops := http.Header{"Authorization": []string{"Bearer ops"}}
	exposures := requestApp(t, a, "GET", "/exposures?as_of=4&known=5", ops, "")
	if exposures.Code != 200 {
		t.Fatalf("exposures: %d %s", exposures.Code, exposures.Body.String())
	}
	var got struct {
		Exposures []map[string]any `json:"exposures"`
	}
	if err := json.Unmarshal(exposures.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Exposures) != 1 || got.Exposures[0]["exploited"] != false {
		t.Fatalf("known exposures = %s", exposures.Body.String())
	}
	summary := requestApp(t, a, "GET", "/summary?as_of=4&known=5", ops, "")
	if summary.Code != 200 || !strings.Contains(summary.Body.String(), `"exploited_open":0`) || !strings.Contains(summary.Body.String(), `"risk":150`) {
		t.Fatalf("known summary = %d %s", summary.Code, summary.Body.String())
	}
}

func TestKnownWorldReplaysOnlyPairsTouchedByLateScans(t *testing.T) {
	a, err := openApp(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.close() })
	reset := `{"teams":[{"team_id":"t1","token":"team"}],"deployments":[{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0,1,2,3,4,5,6]}],"feed_token":"feed","scanner_token":"scan","ops_token":"ops"}`
	if got := requestApp(t, a, "POST", "/_test/reset", nil, reset); got.Code != 204 {
		t.Fatalf("reset: %d %s", got.Code, got.Body.String())
	}
	post := func(path, key, body, token string, status int) {
		t.Helper()
		h := http.Header{"Authorization": []string{"Bearer " + token}, "Idempotency-Key": []string{key}}
		if got := requestApp(t, a, "POST", path, h, body); got.Code != status {
			t.Fatalf("POST %s = %d %s; want %d", path, got.Code, got.Body.String(), status)
		}
	}
	for i, item := range []struct{ pkg, version string }{{"libz", "1.0.0"}, {"libz", "1.1.0"}, {"toolx", "1.0.0"}, {"toolx", "1.1.0"}} {
		post("/releases", fmt.Sprintf("r%d", i), fmt.Sprintf(`{"package":%q,"version":%q,"day":0}`, item.pkg, item.version), "feed", 201)
	}
	for i, pkg := range []string{"libz", "toolx"} {
		body := fmt.Sprintf(`{"advisory_id":"A%d","package":%q,"ranges":[{"introduced":"1.0.0","fixed":"1.1.0"}],"severity":50,"likelihood":10,"day":0}`, i+1, pkg)
		post("/advisories", fmt.Sprintf("a%d", i), body, "feed", 201)
	}
	post("/deployments/d1/scans", "s1", `{"day":1,"packages":[{"package":"libz","version":"1.0.0"},{"package":"toolx","version":"1.0.0"}]}`, "scan", 200)
	post("/releases", "r4", `{"package":"pad","version":"1.0.0","day":4}`, "feed", 201)
	// This accepted late scan is outside the known=3 prefix and fixes both packages.
	post("/deployments/d1/scans", "s2", `{"day":2,"packages":[{"package":"libz","version":"1.1.0"},{"package":"toolx","version":"1.1.0"}]}`, "scan", 200)
	ops := http.Header{"Authorization": []string{"Bearer ops"}}
	current := requestApp(t, a, "GET", "/exposures?as_of=3", ops, "")
	if current.Code != 200 || !strings.Contains(current.Body.String(), `"exposures":[]`) {
		t.Fatalf("current as_of exposures = %d %s; want none", current.Code, current.Body.String())
	}
	known := requestApp(t, a, "GET", "/exposures?as_of=3&known=3", ops, "")
	if known.Code != 200 {
		t.Fatalf("known exposures = %d %s", known.Code, known.Body.String())
	}
	var response struct {
		Exposures []map[string]any `json:"exposures"`
	}
	if err := json.Unmarshal(known.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Exposures) != 2 {
		t.Fatalf("known exposures = %s; want both pre-cutoff pairs", known.Body.String())
	}
	// The second request reuses the same cutoff world for summary.
	summary := requestApp(t, a, "GET", "/summary?as_of=3&known=3", ops, "")
	if summary.Code != 200 || !strings.Contains(summary.Body.String(), `"open_exposures":2`) {
		t.Fatalf("known summary = %d %s; want two exposures", summary.Code, summary.Body.String())
	}
}

func TestKnownWorldCacheSurvivesLaterWritesAndRefreshesLiveHighestDay(t *testing.T) {
	a, err := openApp(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.close() })
	reset := `{"teams":[{"team_id":"t1","token":"team"}],"deployments":[{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0,1,2,3,4,5,6]}],"feed_token":"feed","scanner_token":"scan","ops_token":"ops"}`
	if got := requestApp(t, a, "POST", "/_test/reset", nil, reset); got.Code != 204 {
		t.Fatalf("reset: %d %s", got.Code, got.Body.String())
	}
	post := func(path, key, body, token string, status int) {
		t.Helper()
		h := http.Header{"Authorization": []string{"Bearer " + token}, "Idempotency-Key": []string{key}}
		if got := requestApp(t, a, "POST", path, h, body); got.Code != status {
			t.Fatalf("POST %s = %d %s; want %d", path, got.Code, got.Body.String(), status)
		}
	}
	post("/releases", "r1", `{"package":"libz","version":"1.0.0","day":0}`, "feed", 201)
	post("/releases", "r2", `{"package":"libz","version":"1.1.0","day":0}`, "feed", 201)
	post("/advisories", "a1", `{"advisory_id":"A1","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"1.1.0"}],"severity":50,"likelihood":10,"day":0}`, "feed", 201)
	post("/deployments/d1/scans", "s1", `{"day":1,"packages":[{"package":"libz","version":"1.0.0"}]}`, "scan", 200)
	post("/releases", "r3", `{"package":"pad","version":"1.0.0","day":5}`, "feed", 201)
	ops := http.Header{"Authorization": []string{"Bearer ops"}}
	get := func(path string) {
		t.Helper()
		if got := requestApp(t, a, "GET", path, ops, ""); got.Code != 200 {
			t.Fatalf("GET %s = %d %s", path, got.Code, got.Body.String())
		}
	}
	get("/exposures?as_of=1&known=1")
	if got := a.knownWorldBuilds.Load(); got != 1 {
		t.Fatalf("known world builds after warm = %d, want 1", got)
	}
	// Day 5 fixed the known=1 cutoff. A still later write cannot change it.
	post("/releases", "r4", `{"package":"pad","version":"1.1.0","day":6}`, "feed", 201)
	get("/exposures?as_of=1&known=1")
	if got := a.knownWorldBuilds.Load(); got != 1 {
		t.Fatalf("fixed known cutoff rebuilt after later write: builds=%d", got)
	}

	// At the current highest day there is no later-day event yet. Its prefix is
	// cached under the exclusive end sequence and must change after a same-day write.
	get("/exposures?as_of=6&known=6")
	if got := a.knownWorldBuilds.Load(); got != 2 {
		t.Fatalf("highest-day known world builds = %d, want 2", got)
	}
	post("/releases", "r5", `{"package":"pad","version":"1.2.0","day":6}`, "feed", 201)
	get("/exposures?as_of=6&known=6")
	if got := a.knownWorldBuilds.Load(); got != 3 {
		t.Fatalf("highest-day known world did not rebuild after same-day write: builds=%d", got)
	}
	// A day-7 write now fixes known=6 at exactly the old exclusive boundary,
	// so that unchanged prefix can be reused without another replay.
	post("/releases", "r6", `{"package":"pad","version":"1.3.0","day":7}`, "feed", 201)
	get("/exposures?as_of=6&known=6")
	if got := a.knownWorldBuilds.Load(); got != 3 {
		t.Fatalf("fixed highest-day prefix replayed after later-day write: builds=%d", got)
	}
}

func TestPartialDeploymentChangesCarryForwardFieldsAcrossViewsAndPlans(t *testing.T) {
	a, err := openApp(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.close() })
	baseWindows := []int{0, 3}
	changedWindows := []int{0, 5}
	criticality1, criticality4 := 1, 4
	a.s.Highest = 6
	a.s.Tokens["ops"] = caller{Role: "ops"}
	a.s.Deployments["d1"] = &deployment{ID: "d1", TeamID: "t1", Criticality: 4, Windows: changedWindows, Packages: map[string]string{}}
	a.s.InitialDeployments["d1"] = deploymentSnapshot{Criticality: 3, Windows: baseWindows}
	a.s.Deployments["d2"] = &deployment{ID: "d2", TeamID: "t1", Criticality: 2, Windows: []int{1, 2}, Packages: map[string]string{}}
	a.s.InitialDeployments["d2"] = deploymentSnapshot{Criticality: 2, Windows: []int{1, 2}}
	a.s.Deployments["d3"] = &deployment{ID: "d3", TeamID: "t1", Criticality: 4, Windows: []int{2, 6}, Packages: map[string]string{}}
	a.s.InitialDeployments["d3"] = deploymentSnapshot{Criticality: 3, Windows: []int{0, 3}}
	a.s.Changes = []changeRecord{
		{DeploymentID: "d1", Day: 1, Sequence: 1, Windows: &changedWindows},
		{DeploymentID: "d1", Day: 2, Sequence: 2, Criticality: &criticality1},
		{DeploymentID: "d1", Day: 3, Sequence: 3, Criticality: &criticality4},
		{DeploymentID: "d3", Day: 1, Sequence: 1, Criticality: &criticality1},
		{DeploymentID: "d3", Day: 2, Sequence: 2, Windows: &changedWindows},
	}

	want := []struct {
		day         int
		cutoff      uint64
		criticality int
		windows     []int
	}{
		{day: 0, cutoff: ^uint64(0), criticality: 3, windows: baseWindows},
		{day: 1, cutoff: ^uint64(0), criticality: 3, windows: changedWindows},
		{day: 2, cutoff: ^uint64(0), criticality: 1, windows: changedWindows},
		// The known cutoff between the two changes includes windows only.
		{day: 2, cutoff: 2, criticality: 3, windows: changedWindows},
		{day: 4, cutoff: ^uint64(0), criticality: 4, windows: changedWindows},
	}
	for _, tc := range want {
		got := a.deploymentViewsAtBefore(tc.day, tc.cutoff)["d1"]
		if got.Criticality != tc.criticality || !equalInts(got.Windows, tc.windows) {
			t.Errorf("deployment view day=%d cutoff=%d = criticality %d windows %v, want %d %v", tc.day, tc.cutoff, got.Criticality, got.Windows, tc.criticality, tc.windows)
		}
		other := a.deploymentViewsAtBefore(tc.day, tc.cutoff)["d2"]
		if other.Criticality != 2 || !equalInts(other.Windows, []int{1, 2}) {
			t.Errorf("unmodified deployment changed: %+v", other)
		}
	}
	for day, expected := range map[int]struct {
		criticality int
		windows     []int
	}{
		0: {criticality: 3, windows: []int{0, 3}},
		1: {criticality: 1, windows: []int{0, 3}},
		2: {criticality: 1, windows: changedWindows},
	} {
		got := a.deploymentViewsAt(day)["d3"]
		if got.Criticality != expected.criticality || !equalInts(got.Windows, expected.windows) {
			t.Errorf("reverse-order deployment view day=%d = criticality %d windows %v, want %d %v", day, got.Criticality, got.Windows, expected.criticality, expected.windows)
		}
	}

	for day, windows := range map[int][]int{0: baseWindows, 1: changedWindows, 2: changedWindows, 6: changedWindows} {
		got := requestApp(t, a, "GET", fmt.Sprintf("/deployments/d1?as_of=%d", day), http.Header{"Authorization": []string{"Bearer ops"}}, "")
		if got.Code != 200 || !strings.Contains(got.Body.String(), fmt.Sprintf(`"windows":%s`, mustJSON(t, windows))) {
			t.Errorf("deployment as_of=%d: %d %s; want windows %v", day, got.Code, got.Body.String(), windows)
		}
	}
	plan, _ := a.policyInput(6, 0)
	if got := plan.Deployments["d1"].Windows; !got[0] || !got[5] || got[3] {
		t.Fatalf("plan windows after partial changes = %v; want [0,5]", got)
	}
}

func TestCurrentSummaryDoesNotWaitForHistoricalReplaySlots(t *testing.T) {
	a, err := openApp(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.close() })
	reset := `{"teams":[],"deployments":[],"feed_token":"feed","scanner_token":"scan","ops_token":"ops"}`
	if got := requestApp(t, a, "POST", "/_test/reset", nil, reset); got.Code != 204 {
		t.Fatalf("reset: %d %s", got.Code, got.Body.String())
	}
	a.readSlots = make(chan struct{}, 2)
	a.readSlots <- struct{}{}
	a.readSlots <- struct{}{}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- requestApp(t, a, "GET", "/summary", http.Header{"Authorization": []string{"Bearer ops"}}, "")
	}()
	select {
	case got := <-done:
		if got.Code != 200 {
			t.Fatalf("summary: %d %s", got.Code, got.Body.String())
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("current summary waited on historical replay semaphore")
	}
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	b, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestLateCurrentScanOpensPlanExposureOnPublicationDay(t *testing.T) {
	dir := t.TempDir()
	a, err := openApp(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.close() })
	reset := `{"teams":[{"team_id":"t1","token":"team"}],"deployments":[{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0,1,2,3,4,5,6]}],"feed_token":"feed","scanner_token":"scan","ops_token":"ops"}`
	if got := requestApp(t, a, "POST", "/_test/reset", nil, reset); got.Code != 204 {
		t.Fatalf("reset: %d %s", got.Code, got.Body.String())
	}
	post := func(path, key, body, token string, status int) {
		t.Helper()
		h := http.Header{"Authorization": []string{"Bearer " + token}, "Idempotency-Key": []string{key}}
		if got := requestApp(t, a, "POST", path, h, body); got.Code != status {
			t.Fatalf("POST %s = %d %s; want %d", path, got.Code, got.Body.String(), status)
		}
	}
	post("/releases", "r1", `{"package":"libz","version":"1.0.0","day":0}`, "feed", 201)
	post("/releases", "r2", `{"package":"libz","version":"1.1.0","day":0}`, "feed", 201)
	post("/advisories", "a1", `{"advisory_id":"A1","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"1.1.0"}],"severity":50,"likelihood":10,"day":8}`, "feed", 201)
	post("/deployments/d1/scans", "s1", `{"day":3,"packages":[{"package":"libz","version":"1.0.0"}]}`, "scan", 200)
	if e, ok := a.s.Exposures["d1/A1"]; !ok || e.OpenedDay != 8 {
		t.Fatalf("current exposure = %+v, present=%v; want opened_day 8", e, ok)
	}
	in, _ := a.policyInput(8, 0)
	if len(in.Exposures) != 1 || in.Exposures[0].OpenedDay != 8 {
		t.Fatalf("plan exposures = %+v; want exposure opened on day 8", in.Exposures)
	}
	post("/releases", "r3", `{"package":"pad","version":"1.0.0","day":10}`, "feed", 201)
	post("/deployments/d1/scans", "s2", `{"day":10,"packages":[{"package":"libz","version":"1.0.0"}]}`, "scan", 200)
	post("/releases", "r4", `{"package":"pad","version":"1.1.0","day":12}`, "feed", 201)
	post("/deployments/d1/scans", "s3", `{"day":6,"packages":[{"package":"libz","version":"1.0.0"}]}`, "scan", 200)
	state := a.s
	state.ExposureHistory = a.exposureHistoryRows()
	if got := a.s.Exposures["d1/A1"]; got.OpenedDay != 8 || !validState(&state) {
		t.Fatalf("late scan current state = %+v; stateValid=%v; want opened_day 8 and valid state", got, validState(&state))
	}
	if err := a.close(); err != nil {
		t.Fatal(err)
	}
	a, err = openApp(dir)
	if err != nil {
		t.Fatalf("reopen after late scan: %v", err)
	}
	if got := a.s.Exposures["d1/A1"]; got.OpenedDay != 8 {
		t.Fatalf("reopened current exposure = %+v; want opened_day 8", got)
	}
}

func TestStage4ExportImportPreservesAmendWithdrawAndSinceFlag(t *testing.T) {
	for _, scenario := range []string{"amend", "withdraw", "since"} {
		t.Run(scenario, func(t *testing.T) {
			a, err := openApp(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = a.close() })
			reset := `{"teams":[{"team_id":"t1","token":"team"}],"deployments":[{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0,1,2,3,4,5,6]}],"feed_token":"feed","scanner_token":"scan","ops_token":"ops"}`
			if got := requestApp(t, a, "POST", "/_test/reset", nil, reset); got.Code != 204 {
				t.Fatalf("reset: %d %s", got.Code, got.Body.String())
			}
			post := func(path, key, body, token string, status int) {
				t.Helper()
				h := http.Header{"Authorization": []string{"Bearer " + token}, "Idempotency-Key": []string{key}}
				if got := requestApp(t, a, "POST", path, h, body); got.Code != status {
					t.Fatalf("POST %s = %d %s; want %d", path, got.Code, got.Body.String(), status)
				}
			}
			post("/releases", "r1", `{"package":"libz","version":"1.0.0","day":0}`, "feed", 201)
			post("/releases", "r2", `{"package":"libz","version":"1.1.0","day":0}`, "feed", 201)
			post("/releases", "r3", `{"package":"libz","version":"1.2.0","day":0}`, "feed", 201)
			post("/advisories", "a1", `{"advisory_id":"A1","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"1.2.0"}],"severity":50,"likelihood":10,"day":0}`, "feed", 201)
			post("/deployments/d1/scans", "s1", `{"day":0,"packages":[{"package":"libz","version":"1.0.0"}]}`, "scan", 200)
			switch scenario {
			case "amend":
				post("/advisories/A1/amendments", "m1", `{"day":1,"severity":9}`, "feed", 200)
			case "withdraw":
				post("/advisories/A1/withdrawal", "w1", `{"day":1}`, "feed", 200)
			case "since":
				post("/advisories/A1/exploited", "x1", `{"day":2,"since":1}`, "feed", 200)
			}
			blob, err := json.Marshal(a.exportState())
			if err != nil {
				t.Fatal(err)
			}
			if got := requestApp(t, a, "POST", "/_test/import", nil, string(blob)); got.Code != 204 {
				t.Fatalf("import export: %d %s", got.Code, got.Body.String())
			}
			if again, err := json.Marshal(a.exportState()); err != nil {
				t.Fatal(err)
			} else if !bytes.Equal(blob, again) {
				t.Fatalf("export changed across round trip for %s", scenario)
			}
		})
	}
}

func TestExportImportPreservesSameDayExposureTimelineAndLaterLateScan(t *testing.T) {
	a, err := openApp(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.close() })
	reset := `{"teams":[{"team_id":"t1","token":"team"}],"deployments":[{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0,1,2,3,4,5,6]}],"feed_token":"feed","scanner_token":"scan","ops_token":"ops"}`
	if got := requestApp(t, a, "POST", "/_test/reset", nil, reset); got.Code != 204 {
		t.Fatalf("reset: %d %s", got.Code, got.Body.String())
	}
	post := func(path, key, body string) {
		t.Helper()
		h := http.Header{"Authorization": []string{"Bearer feed"}, "Idempotency-Key": []string{key}}
		token := "feed"
		if strings.Contains(path, "/scans") {
			token = "scan"
			h.Set("Authorization", "Bearer scan")
		}
		status := 201
		if token == "scan" {
			status = 200
		}
		if got := requestApp(t, a, "POST", path, h, body); got.Code != status {
			t.Fatalf("POST %s = %d %s; want %d", path, got.Code, got.Body.String(), status)
		}
	}
	for i, v := range []string{"1.2.0", "1.3.0", "1.10.0"} {
		post("/releases", fmt.Sprintf("r%d", i), fmt.Sprintf(`{"package":"libz","version":%q,"day":0}`, v))
	}
	post("/advisories", "a1", `{"advisory_id":"A1","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"2.0.0"}],"severity":50,"likelihood":10,"day":0}`)
	post("/deployments/d1/scans", "s1", `{"day":1,"packages":[{"package":"libz","version":"1.3.0"}]}`)
	post("/deployments/d1/scans", "s2", `{"day":2,"packages":[{"package":"libz","version":"1.2.0"}]}`)
	post("/deployments/d1/scans", "s3", `{"day":2,"packages":[{"package":"libz","version":"1.10.0"}]}`)
	post("/releases", "r4", `{"package":"pad","version":"1.0.0","day":6}`)
	ops := http.Header{"Authorization": []string{"Bearer ops"}}
	versionAt := func(path string) string {
		t.Helper()
		got := requestApp(t, a, "GET", path, ops, "")
		if got.Code != 200 {
			t.Fatalf("GET %s = %d %s", path, got.Code, got.Body.String())
		}
		var response struct {
			Exposures []struct {
				DeploymentID string `json:"deployment_id"`
				AdvisoryID   string `json:"advisory_id"`
				Version      string `json:"version"`
			} `json:"exposures"`
		}
		if err := json.Unmarshal(got.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		for _, e := range response.Exposures {
			if e.DeploymentID == "d1" && e.AdvisoryID == "A1" {
				return e.Version
			}
		}
		return ""
	}
	for _, path := range []string{"/exposures?as_of=1", "/exposures?as_of=1&known=5"} {
		if got := versionAt(path); got != "1.3.0" {
			t.Fatalf("%s version before export = %q, want 1.3.0", path, got)
		}
	}
	blob, err := json.Marshal(a.exportState())
	if err != nil {
		t.Fatal(err)
	}
	if got := requestApp(t, a, "POST", "/_test/import", nil, string(blob)); got.Code != 204 {
		t.Fatalf("import own export = %d %s", got.Code, got.Body.String())
	}
	for _, path := range []string{"/exposures?as_of=1", "/exposures?as_of=1&known=5"} {
		if got := versionAt(path); got != "1.3.0" {
			t.Fatalf("%s version after round trip = %q, want 1.3.0", path, got)
		}
	}
	// A still later accepted request carries a late scan. Current as_of must
	// incorporate it, while known=5 remains at the pre-cutoff event prefix.
	h := http.Header{"Authorization": []string{"Bearer scan"}, "Idempotency-Key": []string{"s4"}}
	if got := requestApp(t, a, "POST", "/deployments/d1/scans", h, `{"day":1,"packages":[{"package":"libz","version":"1.2.0"}]}`); got.Code != 200 {
		t.Fatalf("late scan = %d %s", got.Code, got.Body.String())
	}
	if got := versionAt("/exposures?as_of=1"); got != "1.2.0" {
		t.Fatalf("current as_of after late scan = %q, want 1.2.0", got)
	}
	if got := versionAt("/exposures?as_of=1&known=5"); got != "1.3.0" {
		t.Fatalf("known prefix after late scan = %q, want 1.3.0", got)
	}
}

func TestLegacyImportsPreserveLastAcceptedSameDayScanInPlan(t *testing.T) {
	for _, schema := range []int{0, 3, 4} {
		t.Run(fmt.Sprintf("schema_%d", schema), func(t *testing.T) {
			a, err := openApp(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = a.close() })
			reset := `{"teams":[{"team_id":"t1","token":"team"}],"deployments":[{"deployment_id":"d3","team_id":"t1","criticality":3,"windows":[0,1,2,3,4,5,6]}],"feed_token":"feed","scanner_token":"scan","ops_token":"ops"}`
			if got := requestApp(t, a, "POST", "/_test/reset", nil, reset); got.Code != 204 {
				t.Fatalf("reset: %d %s", got.Code, got.Body.String())
			}
			for i, v := range []string{"0.1.1", "0.2.2", "2.3.2"} {
				h := http.Header{"Authorization": []string{"Bearer feed"}, "Idempotency-Key": []string{fmt.Sprintf("r%d", i)}}
				body := fmt.Sprintf(`{"package":"lib0","version":%q,"day":0}`, v)
				if got := requestApp(t, a, "POST", "/releases", h, body); got.Code != 201 {
					t.Fatalf("release %s = %d %s", v, got.Code, got.Body.String())
				}
			}
			for i, v := range []string{"0.1.1", "2.3.2"} {
				h := http.Header{"Authorization": []string{"Bearer scan"}, "Idempotency-Key": []string{fmt.Sprintf("s%d", i)}}
				body := fmt.Sprintf(`{"day":14,"packages":[{"package":"lib0","version":%q}]}`, v)
				if got := requestApp(t, a, "POST", "/deployments/d3/scans", h, body); got.Code != 200 {
					t.Fatalf("scan %s = %d %s", v, got.Code, got.Body.String())
				}
			}
			state := a.exportState()
			state.SchemaVersion = schema
			if schema == 0 { // stage-1/2: no moment sequence or derived stage-3 indexes.
				state.InitialDeployments = nil
				state.ReleaseRecords = nil
				state.Yanks = nil
				state.Freezes = nil
				state.Acceptances = nil
				state.KnownEvents = nil
				state.MomentSequence = 0
				for i := range state.Scans {
					state.Scans[i].Sequence = 0
				}
			}
			blob, err := json.Marshal(state)
			if err != nil {
				t.Fatal(err)
			}
			if got := requestApp(t, a, "POST", "/_test/import", nil, string(blob)); got.Code != 204 {
				t.Fatalf("import schema %d = %d %s", schema, got.Code, got.Body.String())
			}
			in, texts := a.policyInput(15, 1)
			pkg := policy.Pkg{Ecosystem: "plain", Name: "lib0"}
			dep := in.Deployments["d3"]
			if dep == nil {
				t.Fatal("deployment missing from plan input")
			}
			if got := texts[pkg][dep.Packages[pkg]]; got != "2.3.2" {
				t.Fatalf("schema %d plan input version = %q, want the latest accepted same-day scan 2.3.2", schema, got)
			}
			h := http.Header{"Authorization": []string{"Bearer ops"}, "Idempotency-Key": []string{"plan"}}
			if got := requestApp(t, a, "POST", "/plans", h, `{"day":15,"slots":1}`); got.Code != 201 {
				t.Fatalf("plan schema %d = %d %s", schema, got.Code, got.Body.String())
			} else if strings.Contains(got.Body.String(), `"version":"0.2.2"`) {
				t.Fatalf("schema %d plan proposed downgrade: %s", schema, got.Body.String())
			}
		})
	}
}

func TestPackageScanIndexPreservesCutoffSpecificScanEvents(t *testing.T) {
	a := &app{s: emptyState()}
	a.s.Highest = 5
	a.s.Deployments["d1"] = &deployment{ID: "d1", Packages: map[string]string{}}
	a.s.Advisories["A1"] = &advisory{
		ID: "A1", Ecosystem: "plain", Package: "libz", Day: 0, PublishedSeq: 1,
		InitialRanges: []rangeJSON{{Fixed: testStringPtr("2.0.0")}},
		RangeJSON:     []rangeJSON{{Fixed: testStringPtr("2.0.0")}}, Severity: 50,
	}
	// The day-3 late scan was accepted after the day-5 scan. Chronologically it
	// makes the day-5 scan look redundant, but a known cutoff can exclude day 3
	// while retaining day 5, so both records must remain in the package index.
	a.s.Scans = []scanRecord{
		{DeploymentID: "d1", Day: 5, Sequence: 2, Packages: map[string]string{"plain/libz": "1.2.0"}},
		{DeploymentID: "d1", Day: 3, Sequence: 3, Packages: map[string]string{"plain/libz": "1.2.0"}},
	}
	a.s.MomentSequence = 3
	a.rebuildHistoryIndexes()
	got := a.knownExposuresAtBefore(5, 3)
	if len(got) != 1 || got[0].Version != "1.2.0" || got[0].OpenedDay != 5 {
		t.Fatalf("known prefix rows = %+v; want the day-5 version 1.2.0 exposure", got)
	}
}

func TestOptimizedExposureViewsMatchUnindexedReplayRandomHistories(t *testing.T) {
	const seedCount = 2000
	packages := []string{"plain/libq", "plain/libz"}
	versions := []string{"1.1.0", "1.2.0", "1.3.0", "2.1.0"}
	for seed := int64(1); seed <= seedCount; seed++ {
		rng := rand.New(rand.NewSource(seed))
		a := &app{s: emptyState()}
		a.s.Highest = 8
		depIDs := []string{"d1", "d2"}
		advIDs := []string{"A1", "A2"}
		advPkg := map[string]string{"A1": packages[0], "A2": packages[1]}
		for _, dep := range depIDs {
			a.s.Deployments[dep] = &deployment{ID: dep, TeamID: "t1", Criticality: 3, Windows: []int{0, 1, 2, 3, 4, 5, 6}, Packages: map[string]string{}}
			a.s.InitialDeployments[dep] = deploymentSnapshot{Criticality: 3, Windows: []int{0, 1, 2, 3, 4, 5, 6}}
		}
		seq := uint64(0)
		for _, aid := range advIDs {
			seq++
			day := rng.Intn(3)
			severity := 20 + rng.Intn(80)
			a.s.Advisories[aid] = &advisory{
				ID: aid, Ecosystem: "plain", Package: strings.TrimPrefix(advPkg[aid], "plain/"),
				Day: day, PublishedSeq: seq, Severity: severity, InitialSeverity: severity, Likelihood: 100,
				InitialRanges: []rangeJSON{{Introduced: testStringPtr("1.0.0"), Fixed: testStringPtr("2.0.0")}},
				RangeJSON:     []rangeJSON{{Introduced: testStringPtr("1.0.0"), Fixed: testStringPtr("2.0.0")}},
			}
		}
		// Same-day and late scans are accepted in a separate sequence from their
		// event days. Complete package maps also exercise package removals.
		for i := 0; i < 8; i++ {
			seq++
			pkgs := map[string]string{}
			for _, pkg := range packages {
				if rng.Intn(3) != 0 {
					pkgs[pkg] = versions[rng.Intn(len(versions))]
				}
			}
			a.s.Scans = append(a.s.Scans, scanRecord{DeploymentID: depIDs[rng.Intn(len(depIDs))], Day: rng.Intn(9), Sequence: seq, Packages: pkgs})
		}
		for _, aid := range advIDs {
			adv := a.s.Advisories[aid]
			for i := 0; i < 2; i++ {
				seq++
				day := adv.Day + rng.Intn(9-adv.Day)
				severity := 20 + rng.Intn(80)
				adv.Amendments = append(adv.Amendments, amendmentRecord{
					Day: day, Sequence: seq,
					Ranges:   []rangeJSON{{Introduced: testStringPtr("1.0.0"), Fixed: testStringPtr(versions[1+rng.Intn(3)])}},
					Severity: &severity,
				})
			}
			if rng.Intn(3) == 0 {
				seq++
				day := adv.Day + rng.Intn(9-adv.Day)
				adv.WithdrawnDay = &day
				adv.WithdrawnSeq = seq
			}
			if rng.Intn(2) == 0 {
				seq++
				day := adv.Day + rng.Intn(9-adv.Day)
				adv.Exploited = &day
				adv.ExploitedSeq = seq
			}
		}
		for i := 0; i < 3; i++ {
			seq++
			crit := rng.Intn(5) + 1
			change := changeRecord{DeploymentID: depIDs[rng.Intn(len(depIDs))], Day: rng.Intn(9), Sequence: seq}
			if rng.Intn(2) == 0 {
				change.Criticality = &crit
			}
			if rng.Intn(2) == 0 {
				windows := []int{rng.Intn(7)}
				change.Windows = &windows
			}
			a.s.Changes = append(a.s.Changes, change)
		}
		for i := 0; i < 3; i++ {
			seq++
			a.s.Acceptances = append(a.s.Acceptances, acceptanceRecord{
				DeploymentID: depIDs[rng.Intn(len(depIDs))], AdvisoryID: advIDs[rng.Intn(len(advIDs))],
				From: rng.Intn(9), Until: 9, Sequence: seq,
			})
		}
		a.s.MomentSequence = seq
		a.rebuildHistoryIndexes()
		for _, dep := range depIDs {
			for _, aid := range advIDs {
				pair := exposurePairKey{deployment: dep, advisory: aid}
				a.exposureHistoryByPair[pair] = a.replayExposurePairUnindexed(dep, aid, 8, ^uint64(0))
			}
		}
		a.rebuildExposurePairDayIndex()
		for day := 0; day <= 8; day++ {
			want := referenceIntervalsAt(a, day)
			if got := a.exposureIntervalsAt(day); !sameExposureRows(got, want) {
				t.Fatalf("seed=%d as_of=%d optimized intervals differ from full replay\ngot=%+v\nwant=%+v", seed, day, got, want)
			}
			// Exercise the day memo against the unindexed replay oracle for every
			// generated history, including days read around late and same-day events.
			memo := a.memoizedAsOf(day)
			wantMemo := referenceActiveRows(a, depIDs, advIDs, day, ^uint64(0))
			if !sameMemoRows(memo.rows, wantMemo) {
				t.Fatalf("seed=%d as_of=%d memoized rows differ from unindexed replay\ngot=%+v\nwant=%+v", seed, day, memo.rows, wantMemo)
			}
			if got, want := a.memoizedAsOfSummary(memo, day, ^uint64(0)), referenceAsOfSummary(a, wantMemo, day); got != want {
				t.Fatalf("seed=%d as_of=%d memoized summary = %+v, want %+v", seed, day, got, want)
			}
			summaryBuilds := a.asOfMemoSummaryBuilds.Load()
			if again := a.memoizedAsOfSummary(memo, day, ^uint64(0)); again != referenceAsOfSummary(a, wantMemo, day) || a.asOfMemoSummaryBuilds.Load() != summaryBuilds {
				t.Fatalf("seed=%d as_of=%d warm summary changed or rebuilt", seed, day)
			}
			builds := a.asOfMemoBuilds.Load()
			if again := a.memoizedAsOf(day); again != memo || a.asOfMemoBuilds.Load() != builds {
				t.Fatalf("seed=%d as_of=%d memo hit rebuilt or replaced the cached entry", seed, day)
			}
			for cutoff := uint64(1); cutoff <= seq+1; cutoff++ {
				want := referenceActiveRows(a, depIDs, advIDs, day, cutoff)
				world := a.buildKnownWorld(day, cutoff)
				if world == nil || !sameExposureRows(world.rows, want) {
					t.Fatalf("seed=%d as_of=%d cutoff=%d optimized known view differs from full replay\ngot=%+v\nwant=%+v", seed, day, cutoff, world, want)
				}
				if !sameDecoratedRows(a, world.rows, want, day, cutoff) {
					t.Fatalf("seed=%d as_of=%d cutoff=%d decorated known view differs from full replay", seed, day, cutoff)
				}
				views := a.deploymentViewsAtBefore(day, cutoff)
				for _, dep := range depIDs {
					if !sameDeploymentView(views[dep], referenceDeploymentView(a, dep, day, cutoff)) {
						t.Fatalf("seed=%d as_of=%d cutoff=%d deployment %s differs from partial-change replay", seed, day, cutoff, dep)
					}
				}
			}
		}
	}
}

func referenceAsOfSummary(a *app, rows []exposure, day int) summaryTotals {
	views := a.deploymentViewsAtBefore(day, ^uint64(0))
	totals := summaryTotals{Open: len(rows)}
	for _, e := range rows {
		adv := a.advisoryAtBefore(e.AdvisoryID, day, ^uint64(0))
		if adv == nil {
			continue
		}
		fixBy := e.OpenedDay + severityDelay(adv.Severity)
		accepted := a.acceptedUntilBefore(e.DeploymentID, e.AdvisoryID, day, ^uint64(0))
		exploited := adv.Exploited != nil && *adv.Exploited <= day
		if day > fixBy && accepted == nil {
			totals.Overdue++
		}
		if exploited {
			totals.Exploited++
		}
		if dep := views[e.DeploymentID]; dep != nil {
			weight := dep.Criticality * adv.Severity
			if accepted != nil {
				weight = 0
			}
			if exploited {
				weight *= 10
			}
			if day > fixBy && accepted == nil {
				weight *= 5
			}
			totals.Risk += weight
		}
	}
	return totals
}

func TestAsOfMemoInvalidationBoundaries(t *testing.T) {
	const day = 20
	tests := []struct {
		name string
		typ  string
		body string
		want int
		ok   bool
	}{
		{"release", "release", `{"day":20}`, day, true},
		{"yank", "yank", `{"day":20}`, day, true},
		{"publish", "advisory", `{"day":20}`, day, true},
		{"amendment", "amendment", `{"day":20}`, day, true},
		{"withdrawal", "withdrawal", `{"day":20}`, day, true},
		{"scan", "scan", `{"day":20}`, day, true},
		{"deployment change", "change", `{"day":20}`, day, true},
		{"acceptance from day", "acceptance", `{"day":20}`, day, true},
		{"flag", "exploit", `{"day":20}`, day, true},
		{"flag since", "exploit", `{"day":20,"since":16}`, 16, true},
		{"plan", "plan", `{"day":20}`, 0, false},
		{"token", "token", `{"day":20}`, 0, false},
		{"freeze", "freeze", `{"day":20}`, 0, false},
		{"malformed exposure write", "scan", `{"day":"bad"}`, 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := minAsOfDayForWrite(tt.typ, []byte(tt.body))
			if got != tt.want || ok != tt.ok {
				t.Fatalf("minAsOfDayForWrite(%s) = (%d, %t), want (%d, %t)", tt.typ, got, ok, tt.want, tt.ok)
			}
		})
	}

	// Inclusive invalidation must preserve the day before a write's earliest
	// effect and evict that day and every later one.
	for _, earliest := range []int{day, day - 14, day - 4, 0} {
		a := &app{s: emptyState()}
		store := a.sharedAsOfMemoStore()
		for _, d := range []int{0, day - 15, day - 1, day, day + 1} {
			entry := &asOfMemoEntry{bytes: 10}
			element := store.order.PushFront(asOfMemoItem{day: d, entry: entry})
			store.entries[d] = element
			store.bytes += entry.bytes
		}
		a.invalidateAsOfMemoFrom(earliest)
		for cachedDay := range store.entries {
			if cachedDay >= earliest {
				t.Fatalf("invalidateFrom(%d) retained cached day %d", earliest, cachedDay)
			}
		}
		for _, cachedDay := range []int{day - 1, day - 15} {
			if cachedDay < earliest && store.entries[cachedDay] == nil {
				t.Fatalf("invalidateFrom(%d) evicted unaffected day %d", earliest, cachedDay)
			}
		}
	}
}

func TestAsOfMemoSingleflightAndWholesaleClear(t *testing.T) {
	a := &app{s: emptyState()}
	a.s.Highest = 10
	const readers = 32
	start := make(chan struct{})
	entries := make([]*asOfMemoEntry, readers)
	var wg sync.WaitGroup
	for i := range entries {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			entries[i] = a.memoizedAsOf(4)
		}(i)
	}
	close(start)
	wg.Wait()
	if a.asOfMemoBuilds.Load() != 1 {
		t.Fatalf("concurrent same-day reads built %d entries, want 1", a.asOfMemoBuilds.Load())
	}
	for i := 1; i < len(entries); i++ {
		if entries[i] != entries[0] {
			t.Fatalf("reader %d received a different immutable entry", i)
		}
	}
	a.clearAsOfMemo()
	if store := a.sharedAsOfMemoStore(); len(store.entries) != 0 || store.bytes != 0 || store.order.Len() != 0 {
		t.Fatalf("wholesale clear left memo state: entries=%d bytes=%d order=%d", len(store.entries), store.bytes, store.order.Len())
	}
}

func TestAsOfMemoInvalidationAgainstWritesAtDayBoundaries(t *testing.T) {
	a, err := openApp(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.close() })
	reset := `{"teams":[{"team_id":"t1","token":"teamtoken"}],"deployments":[{"deployment_id":"d1","team_id":"t1","criticality":2,"windows":[0,1,2,3,4,5,6]}],"feed_token":"feedtoken","scanner_token":"scantoken","ops_token":"opstoken"}`
	if got := requestApp(t, a, "POST", "/_test/reset", nil, reset); got.Code != 204 {
		t.Fatalf("reset: %d %s", got.Code, got.Body.String())
	}
	feed := http.Header{"Authorization": []string{"Bearer feedtoken"}}
	scanner := http.Header{"Authorization": []string{"Bearer scantoken"}}
	ops := http.Header{"Authorization": []string{"Bearer opstoken"}}
	post := func(path, key, body string, headers http.Header) {
		t.Helper()
		h := headers.Clone()
		h.Set("Idempotency-Key", key)
		if got := requestApp(t, a, "POST", path, h, body); got.Code < 200 || got.Code >= 300 {
			t.Fatalf("POST %s: %d %s", path, got.Code, got.Body.String())
		}
	}
	post("/releases", "base-release", `{"ecosystem":"heron","package":"libz","version":"1.0.0","day":0}`, feed)
	post("/advisories", "base-advisory", `{"ecosystem":"heron","advisory_id":"A1","package":"libz","ranges":[{"introduced":null,"fixed":"2.0.0"}],"severity":60,"likelihood":100,"day":0}`, feed)
	post("/deployments/d1/scans", "base-scan", `{"day":1,"packages":[{"ecosystem":"heron","package":"libz","version":"1.0.0"}]}`, scanner)
	// Advance the accepted day without changing an exposure view, then prime
	// entries on both sides of each later write's effective day.
	post("/tokens", "advance-day", `{"role":"scanner","token":"scanner2","day":20}`, ops)
	scanner = http.Header{"Authorization": []string{"Bearer scanner2"}}
	// Exercise the same newest-first warmer used by the service, then verify that
	// every warmed day matches the unindexed replay oracle.
	a.prewarmAsOfDays()

	const day = 20
	boundaryDays := []int{5, 6, 7, 15, 16, 17, 19, 20, 21}
	checkMemo := func() {
		t.Helper()
		for _, viewDay := range boundaryDays {
			got := a.memoizedAsOf(viewDay)
			wantRows := referenceActiveRows(a, []string{"d1"}, []string{"A1", "A2"}, viewDay, ^uint64(0))
			if !sameMemoRows(got.rows, wantRows) {
				t.Fatalf("as_of=%d memo rows differ after write\ngot=%+v\nwant=%+v", viewDay, got.rows, wantRows)
			}
			if want := referenceAsOfSummary(a, wantRows, viewDay); a.memoizedAsOfSummary(got, viewDay, ^uint64(0)) != want {
				t.Fatalf("as_of=%d memo summary = %+v after write, want %+v", viewDay, a.memoizedAsOfSummary(got, viewDay, ^uint64(0)), want)
			}
		}
	}
	writes := []struct {
		name string
		path string
		key  string
		body string
		head http.Header
		min  int
	}{
		{"release", "/releases", "later-release", `{"ecosystem":"heron","package":"libz","version":"1.2.0","day":20}`, feed, 20},
		{"yank", "/yanks", "later-yank", `{"ecosystem":"heron","package":"libz","version":"1.2.0","day":20}`, feed, 20},
		{"publish", "/advisories", "publish-a2", `{"ecosystem":"heron","advisory_id":"A2","package":"libz","ranges":[{"introduced":null,"fixed":"2.0.0"}],"severity":70,"likelihood":100,"day":20}`, feed, 20},
		{"amendment", "/advisories/A1/amendments", "amend-a1", `{"day":20,"severity":80}`, feed, 20},
		{"withdrawal", "/advisories/A2/withdrawal", "withdraw-a2", `{"day":20}`, feed, 20},
		{"late scan at floor", "/deployments/d1/scans", "late-scan", `{"day":6,"packages":[{"ecosystem":"heron","package":"libz","version":"1.0.0"}]}`, scanner, 6},
		{"deployment change", "/deployments/d1/changes", "change-d1", `{"day":20,"criticality":5}`, ops, 20},
		{"acceptance", "/acceptances", "accept-a1", `{"deployment_id":"d1","advisory_id":"A1","until":25,"day":20}`, ops, 20},
		{"flag since", "/advisories/A1/exploited", "exploit-a1", `{"day":20,"since":16}`, feed, 16},
	}
	for _, write := range writes {
		before := make(map[int]*asOfMemoEntry, len(boundaryDays))
		for _, viewDay := range boundaryDays {
			before[viewDay] = a.memoizedAsOf(viewDay)
		}
		post(write.path, write.key, write.body, write.head)
		store := a.sharedAsOfMemoStore()
		store.mu.Lock()
		for _, viewDay := range boundaryDays {
			_, present := store.entries[viewDay]
			if viewDay >= write.min && present {
				store.mu.Unlock()
				t.Fatalf("write %s retained affected day %d", write.name, viewDay)
			}
			if viewDay < write.min && present && store.entries[viewDay].Value.(asOfMemoItem).entry != before[viewDay] {
				store.mu.Unlock()
				t.Fatalf("write %s replaced unaffected day %d", write.name, viewDay)
			}
		}
		store.mu.Unlock()
		// Refill the warmed prefix after invalidation. In particular, the late
		// scan below changes day 6 through 19 and must rebuild those rows correctly.
		a.prewarmAsOfDays()
		checkMemo()
	}
	// Imported acceptance histories can preserve a `from` day earlier than the
	// accepted request's day. Simulate that event explicitly and invalidate from
	// its earliest affected day so cached summaries are checked against the oracle.
	legacyAcceptance := acceptanceRecord{DeploymentID: "d1", AdvisoryID: "A1", From: 16, Until: 25, Sequence: a.nextMoment()}
	a.s.Acceptances = append(a.s.Acceptances, legacyAcceptance)
	key := exposurePairKey{deployment: "d1", advisory: "A1"}
	a.acceptancesByPair[key] = append(a.acceptancesByPair[key], legacyAcceptance)
	a.invalidateAsOfMemoFrom(legacyAcceptance.From)
	a.prewarmAsOfDays()
	checkMemo()
	// Day 21 is now accepted and the API can read all d-1, d, and d+1 cases.
	post("/tokens", "advance-day-21", `{"role":"feed","token":"feed2","day":21}`, ops)
	ops = http.Header{"Authorization": []string{"Bearer opstoken"}}
	for _, viewDay := range []int{day - 1, day, day + 1, day - 14, day - 13, 15, 16, 17} {
		for _, endpoint := range []string{"/summary", "/exposures"} {
			path := fmt.Sprintf("%s?as_of=%d&limit=500", endpoint, viewDay)
			if got := requestApp(t, a, "GET", path, ops, ""); got.Code != 200 {
				t.Fatalf("GET %s: %d %s", path, got.Code, got.Body.String())
			}
		}
	}
}

func referenceActiveRows(a *app, depIDs, advIDs []string, day int, cutoff uint64) []exposure {
	var rows []exposure
	for _, dep := range depIDs {
		for _, aid := range advIDs {
			segments := a.replayExposurePairUnindexed(dep, aid, day, cutoff)
			for i, e := range segments {
				start := e.OpenedDay
				if i > 0 && segments[i-1].OpenedDay == e.OpenedDay && segments[i-1].ClosedDay != nil {
					start = *segments[i-1].ClosedDay
				}
				if start <= day && (e.ClosedDay == nil || day < *e.ClosedDay) {
					rows = append(rows, e)
				}
			}
		}
	}
	return rows
}

func sameMemoRows(left, right []exposure) bool {
	normalize := func(rows []exposure) {
		for i := range rows {
			rows[i].ClosedDay = nil
			rows[i].FixBy = 0 // historical output derives this from the day's advisory version.
			rows[i].AcceptedUntil = nil
		}
	}
	left = append([]exposure(nil), left...)
	right = append([]exposure(nil), right...)
	normalize(left)
	normalize(right)
	return sameExposureRows(left, right)
}

func referenceIntervalsAt(a *app, day int) []exposure {
	var rows []exposure
	for _, segments := range a.exposureHistoryByPair {
		var previous exposure
		var active *exposure
		hasPrevious := false
		for i := range segments {
			e := segments[i]
			start := e.OpenedDay
			if hasPrevious && previous.OpenedDay == e.OpenedDay && previous.ClosedDay != nil {
				start = *previous.ClosedDay
			}
			previous, hasPrevious = e, true
			if start <= day {
				if e.ClosedDay == nil || day < *e.ClosedDay {
					copy := e
					active = &copy
				} else {
					active = nil
				}
			}
		}
		if active != nil {
			rows = append(rows, *active)
		}
	}
	return rows
}

func sameDecoratedRows(a *app, got, want []exposure, day int, cutoff uint64) bool {
	type visible struct {
		DeploymentID, AdvisoryID, Version string
		OpenedDay, FixBy                  int
		Exploited, Overdue                bool
		AcceptedUntil                     *int
	}
	decorate := func(rows []exposure) []visible {
		out := make([]visible, 0, len(rows))
		for _, e := range rows {
			adv := a.advisoryAtBefore(e.AdvisoryID, day, cutoff)
			if adv == nil {
				continue
			}
			fixBy := e.OpenedDay + severityDelay(adv.Severity)
			accepted := a.acceptedUntilBefore(e.DeploymentID, e.AdvisoryID, day, cutoff)
			exploited := adv.Exploited != nil && adv.ExploitedSeq < cutoff && *adv.Exploited <= day
			out = append(out, visible{DeploymentID: e.DeploymentID, AdvisoryID: e.AdvisoryID, Version: e.Version,
				OpenedDay: e.OpenedDay, FixBy: fixBy, Exploited: exploited, Overdue: day > fixBy && accepted == nil, AcceptedUntil: accepted})
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].DeploymentID != out[j].DeploymentID {
				return out[i].DeploymentID < out[j].DeploymentID
			}
			return out[i].AdvisoryID < out[j].AdvisoryID
		})
		return out
	}
	return reflect.DeepEqual(decorate(got), decorate(want))
}

func referenceDeploymentView(a *app, id string, day int, cutoff uint64) *deployment {
	base, ok := a.s.InitialDeployments[id]
	if !ok {
		base = deploymentSnapshot{Criticality: a.s.Deployments[id].Criticality, Windows: a.s.Deployments[id].Windows}
	}
	view := &deployment{ID: id, TeamID: a.s.Deployments[id].TeamID, Criticality: base.Criticality, Windows: append([]int(nil), base.Windows...), Packages: map[string]string{}}
	var lastScan *scanRecord
	for _, scan := range a.s.Scans {
		if scan.DeploymentID == id && scan.Day <= day && scan.Sequence < cutoff && (lastScan == nil || scan.Day > lastScan.Day || scan.Day == lastScan.Day && scan.Sequence >= lastScan.Sequence) {
			lastScan = &scan
		}
	}
	if lastScan != nil {
		view.Packages = clonePackages(lastScan.Packages)
		scanDay := lastScan.Day
		view.LastScan = &scanDay
	} else if len(a.scansByDeployment[id]) == 0 {
		view.Packages = clonePackages(a.s.Deployments[id].Packages)
	}
	var crit, windows *changeRecord
	for i := range a.s.Changes {
		change := &a.s.Changes[i]
		if change.DeploymentID != id || change.Day > day || change.Sequence >= cutoff {
			continue
		}
		newer := func(old *changeRecord) bool {
			return old == nil || change.Day > old.Day || change.Day == old.Day && change.Sequence >= old.Sequence
		}
		if change.Criticality != nil && newer(crit) {
			crit = change
		}
		if change.Windows != nil && newer(windows) {
			windows = change
		}
	}
	if crit != nil {
		view.Criticality = *crit.Criticality
	}
	if windows != nil {
		view.Windows = append([]int(nil), (*windows.Windows)...)
	}
	return view
}

func sameDeploymentView(left, right *deployment) bool {
	if left == nil || right == nil || left.Criticality != right.Criticality || !reflect.DeepEqual(left.Windows, right.Windows) || !reflect.DeepEqual(left.Packages, right.Packages) {
		return false
	}
	if left.LastScan == nil || right.LastScan == nil {
		return left.LastScan == nil && right.LastScan == nil
	}
	return *left.LastScan == *right.LastScan
}

func sameExposureRows(left, right []exposure) bool {
	key := func(rows []exposure) {
		sort.Slice(rows, func(i, j int) bool {
			if rows[i].DeploymentID != rows[j].DeploymentID {
				return rows[i].DeploymentID < rows[j].DeploymentID
			}
			if rows[i].AdvisoryID != rows[j].AdvisoryID {
				return rows[i].AdvisoryID < rows[j].AdvisoryID
			}
			return rows[i].OpenedDay < rows[j].OpenedDay
		})
	}
	left = append([]exposure(nil), left...)
	right = append([]exposure(nil), right...)
	for i := range left {
		left[i].ClosedDay = nil // closed_day is not part of the public exposure row.
	}
	for i := range right {
		right[i].ClosedDay = nil
	}
	key(left)
	key(right)
	return reflect.DeepEqual(left, right)
}

func testStringPtr(value string) *string { return &value }

func TestStage3ScanAndKnownFloorBounds(t *testing.T) {
	a, err := openApp(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.close() })
	reset := `{"teams":[{"team_id":"t1","token":"team"}],"deployments":[{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0,1,2,3,4,5,6]}],"feed_token":"feed","scanner_token":"scan","ops_token":"ops"}`
	if got := requestApp(t, a, "POST", "/_test/reset", nil, reset); got.Code != 204 {
		t.Fatalf("reset: %d", got.Code)
	}
	feed := http.Header{"Authorization": []string{"Bearer feed"}, "Idempotency-Key": []string{"r1"}}
	if got := requestApp(t, a, "POST", "/releases", feed, `{"package":"pad","version":"1.0.0","day":8}`); got.Code != 201 {
		t.Fatalf("release: %d %s", got.Code, got.Body.String())
	}
	stage3 := a.exportState()
	stage3.SchemaVersion = 3
	floor := highestDatedDay(&stage3)
	if floor != 8 {
		t.Fatalf("imported highest day = %d; want 8", floor)
	}
	stage3.SchemaVersion = 4
	stage3.ScanFloor = floor
	a.s = stage3
	a.rebuildHistoryIndexes()
	h := http.Header{"Authorization": []string{"Bearer scan"}, "Idempotency-Key": []string{"s1"}}
	if got := requestApp(t, a, "POST", "/deployments/d1/scans", h, `{"day":7,"packages":[]}`); got.Code != 409 || !strings.Contains(got.Body.String(), "stale_time") {
		t.Fatalf("pre-floor scan = %d %s", got.Code, got.Body.String())
	}
	ops := http.Header{"Authorization": []string{"Bearer ops"}}
	if got := requestApp(t, a, "GET", "/exposures?as_of=6&known=7", ops, ""); got.Code != 422 {
		t.Fatalf("known below imported floor = %d %s", got.Code, got.Body.String())
	}
	if got := requestApp(t, a, "GET", "/exposures?as_of=6&known=8", ops, ""); got.Code != 200 {
		t.Fatalf("known at imported floor = %d %s", got.Code, got.Body.String())
	}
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

func TestEcosystemRecordsYankPlanningAndFreeze(t *testing.T) {
	dir := t.TempDir()
	a, err := openApp(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.close() })
	reset := `{"teams":[{"team_id":"team1","token":"teamtok"}],"deployments":[{"deployment_id":"dep1","team_id":"team1","criticality":3,"windows":[0,1]}],"feed_token":"feedtok","scanner_token":"scantok","ops_token":"opstok"}`
	if got := requestApp(t, a, "POST", "/_test/reset", nil, reset); got.Code != 204 {
		t.Fatalf("reset: %d %s", got.Code, got.Body.String())
	}
	feed := http.Header{"Authorization": []string{"Bearer feedtok"}}
	for i, v := range []string{"1.9", "2.0", "2.1"} {
		h := feed.Clone()
		h.Set("Idempotency-Key", fmt.Sprintf("rel-%d", i))
		body := fmt.Sprintf(`{"ecosystem":"heron","package":"libz","version":%q,"day":0}`, v)
		if got := requestApp(t, a, "POST", "/releases", h, body); got.Code != 201 {
			t.Fatalf("release: %d %s", got.Code, got.Body.String())
		}
	}
	badEco := feed.Clone()
	badEco.Set("Idempotency-Key", "bad-eco")
	if got := requestApp(t, a, "POST", "/releases", badEco, `{"ecosystem":null,"package":"x","version":"1.0.0","day":0}`); got.Code != 422 {
		t.Fatalf("non-string ecosystem accepted: %d %s", got.Code, got.Body.String())
	}
	badEco.Set("Idempotency-Key", "empty-eco")
	if got := requestApp(t, a, "POST", "/releases", badEco, `{"ecosystem":"","package":"x","version":"1.0.0","day":0}`); got.Code != 422 {
		t.Fatalf("empty release ecosystem accepted: %d %s", got.Code, got.Body.String())
	}
	badEco.Set("Idempotency-Key", "empty-adv-eco")
	if got := requestApp(t, a, "POST", "/advisories", badEco, `{"ecosystem":"","advisory_id":"bad","package":"x","ranges":[{"introduced":null,"fixed":null}],"severity":1,"likelihood":1,"day":0}`); got.Code != 422 {
		t.Fatalf("empty advisory ecosystem accepted: %d %s", got.Code, got.Body.String())
	}
	badScan := http.Header{"Authorization": []string{"Bearer scantok"}, "Idempotency-Key": []string{"empty-scan-eco"}}
	if got := requestApp(t, a, "POST", "/deployments/dep1/scans", badScan, `{"day":0,"packages":[{"ecosystem":"","package":"x","version":"1.0.0"}]}`); got.Code != 422 {
		t.Fatalf("empty scan ecosystem accepted: %d %s", got.Code, got.Body.String())
	}
	badEco.Set("Idempotency-Key", "empty-yank-eco")
	if got := requestApp(t, a, "POST", "/yanks", badEco, `{"ecosystem":"","package":"x","version":"1.0.0","day":0}`); got.Code != 422 {
		t.Fatalf("empty yank ecosystem accepted: %d %s", got.Code, got.Body.String())
	}
	dup := feed.Clone()
	dup.Set("Idempotency-Key", "rel-alias")
	if got := requestApp(t, a, "POST", "/releases", dup, `{"ecosystem":"heron","package":"libz","version":"2.0.0","day":0}`); got.Code != 409 || !strings.Contains(got.Body.String(), "already_released") {
		t.Fatalf("equivalent version was not a duplicate release: %d %s", got.Code, got.Body.String())
	}
	adv := `{"ecosystem":"heron","advisory_id":"A1","package":"libz","ranges":[{"introduced":"1.0","fixed":"2.0"}],"severity":75,"likelihood":200,"day":0}`
	h := feed.Clone()
	h.Set("Idempotency-Key", "adv-1")
	if got := requestApp(t, a, "POST", "/advisories", h, adv); got.Code != 201 {
		t.Fatalf("advisory: %d %s", got.Code, got.Body.String())
	}
	scan := `{"day":0,"packages":[{"ecosystem":"heron","package":"libz","version":"1.9"}]}`
	sh := http.Header{"Authorization": []string{"Bearer scantok"}, "Idempotency-Key": []string{"scan-1"}}
	if got := requestApp(t, a, "POST", "/deployments/dep1/scans", sh, `{"day":0,"packages":[{"ecosystem":7,"package":"libz","version":"1.9"}]}`); got.Code != 422 {
		t.Fatalf("non-string scan ecosystem accepted: %d", got.Code)
	}
	if got := requestApp(t, a, "POST", "/deployments/dep1/scans", sh, scan); got.Code != 200 {
		t.Fatalf("scan: %d %s", got.Code, got.Body.String())
	}
	ops := http.Header{"Authorization": []string{"Bearer opstok"}}
	if got := requestApp(t, a, "GET", "/exposures?ecosystem=bad", ops, ""); got.Code != 422 {
		t.Fatalf("bad ecosystem filter: %d", got.Code)
	}
	if got := requestApp(t, a, "GET", "/exposures?ecosystem=heron", ops, ""); got.Code != 200 || !strings.Contains(got.Body.String(), `"ecosystem":"heron"`) {
		t.Fatalf("heron exposures: %d %s", got.Code, got.Body.String())
	}
	yank := `{"ecosystem":"heron","package":"libz","version":"2.0.0","day":0}`
	yh := feed.Clone()
	yh.Set("Idempotency-Key", "yank-1")
	yr := requestApp(t, a, "POST", "/yanks", yh, yank)
	if yr.Code != 200 || !strings.Contains(yr.Body.String(), `"version":"2.0"`) {
		t.Fatalf("yank equivalent release: %d %s", yr.Code, yr.Body.String())
	}
	ph := http.Header{"Authorization": []string{"Bearer opstok"}, "Idempotency-Key": []string{"plan-1"}}
	plan := requestApp(t, a, "POST", "/plans", ph, `{"day":0,"slots":1}`)
	if plan.Code != 201 || !strings.Contains(plan.Body.String(), `"ecosystem":"heron"`) || !strings.Contains(plan.Body.String(), `"version":"2.1"`) {
		t.Fatalf("plan skips yank and echoes release: %d %s", plan.Code, plan.Body.String())
	}
	fh := http.Header{"Authorization": []string{"Bearer teamtok"}, "Idempotency-Key": []string{"freeze-1"}}
	fr := requestApp(t, a, "POST", "/freezes", fh, `{"deployment_id":"dep1","from":1,"until":1,"day":1}`)
	if fr.Code != 201 {
		t.Fatalf("freeze: %d %s", fr.Code, fr.Body.String())
	}
	ph.Set("Idempotency-Key", "plan-2")
	frozen := requestApp(t, a, "POST", "/plans", ph, `{"day":1,"slots":1}`)
	if frozen.Code != 201 || strings.Contains(frozen.Body.String(), `"deployment_id":"dep1"`) {
		t.Fatalf("frozen plan: %d %s", frozen.Code, frozen.Body.String())
	}
	if err := a.snapshotAndTruncate(); err != nil {
		t.Fatalf("snapshot plans: %v", err)
	}
	if err := a.close(); err != nil {
		t.Fatal(err)
	}
	a, err = openApp(dir)
	if err != nil {
		t.Fatalf("reload plans: %v", err)
	}
	ph.Set("Idempotency-Key", "plan-after-restart")
	if got := requestApp(t, a, "POST", "/plans", ph, `{"day":0,"slots":1}`); got.Code != 409 {
		t.Fatalf("persisted plan was not recognized after restart: %d %s", got.Code, got.Body.String())
	}
	exported := requestApp(t, a, "GET", "/_test/export", nil, "")
	if exported.Code != 200 {
		t.Fatalf("export: %d %s", exported.Code, exported.Body.String())
	}
	if got := requestApp(t, a, "POST", "/_test/reset", nil, reset); got.Code != 204 {
		t.Fatalf("reset before import: %d", got.Code)
	}
	if got := requestApp(t, a, "POST", "/_test/import", nil, exported.Body.String()); got.Code != 204 {
		t.Fatalf("import: %d %s", got.Code, got.Body.String())
	}
	replayHeader := feed.Clone()
	replayHeader.Set("Idempotency-Key", "rel-0")
	replay := requestApp(t, a, "POST", "/releases", replayHeader, `{"ecosystem":"heron","package":"libz","version":"1.9","day":0}`)
	if replay.Code != 201 || !strings.Contains(replay.Body.String(), `"version":"1.9"`) {
		t.Fatalf("imported request did not replay: %d %s", replay.Code, replay.Body.String())
	}
}

func TestYankResponseUsesYankDayAndReplaysExactly(t *testing.T) {
	a, err := openApp(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.close() })
	reset := `{"teams":[],"deployments":[],"feed_token":"feedtok","scanner_token":"scantok","ops_token":"opstok"}`
	if got := requestApp(t, a, "POST", "/_test/reset", nil, reset); got.Code != 204 {
		t.Fatalf("reset: %d", got.Code)
	}
	h := http.Header{"Authorization": []string{"Bearer feedtok"}, "Idempotency-Key": []string{"release-1"}}
	if got := requestApp(t, a, "POST", "/releases", h, `{"ecosystem":"heron","package":"libz","version":"2.0","day":0}`); got.Code != 201 {
		t.Fatalf("release: %d %s", got.Code, got.Body.String())
	}
	h.Set("Idempotency-Key", "yank-1")
	body := `{"ecosystem":"heron","package":"libz","version":"2.0.0","day":9}`
	first := requestApp(t, a, "POST", "/yanks", h, body)
	if first.Code != 200 || !strings.Contains(first.Body.String(), `"version":"2.0"`) || !strings.Contains(first.Body.String(), `"day":9`) {
		t.Fatalf("yank response should echo release version and request day: %d %s", first.Code, first.Body.String())
	}
	replay := requestApp(t, a, "POST", "/yanks", h, body)
	if replay.Code != first.Code || !bytes.Equal(replay.Body.Bytes(), first.Body.Bytes()) {
		t.Fatalf("yank replay changed: %d %s, want %d %s", replay.Code, replay.Body.String(), first.Code, first.Body.String())
	}
}

func TestDashboardIsPublicSelfContainedAndHasRequiredSelectors(t *testing.T) {
	a, err := openApp(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.close() })
	got := requestApp(t, a, "GET", "/dashboard", nil, "")
	if got.Code != 200 || !strings.Contains(got.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("dashboard: %d %s", got.Code, got.Header().Get("Content-Type"))
	}
	for _, selector := range []string{"dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error", "summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk", "exposures-ecosystem", "data-testid=\"exposures\"", "base='exposure-'+x.deployment_id+'/'+x.advisory_id", "x.ecosystem+' '+x.package"} {
		if !strings.Contains(got.Body.String(), selector) {
			t.Errorf("dashboard missing %q", selector)
		}
	}
	if strings.Contains(got.Body.String(), "https://") || strings.Contains(got.Body.String(), "http://") {
		t.Fatal("dashboard loads an external host")
	}
}
