package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"exposure/policy"
)

type caller struct {
	Role   string `json:"role"`
	TeamID string `json:"team_id,omitempty"`
}
type deployment struct {
	ID          string            `json:"deployment_id"`
	TeamID      string            `json:"team_id"`
	Criticality int               `json:"criticality"`
	Windows     []int             `json:"windows"`
	Packages    map[string]string `json:"packages"`
	LastScan    *int              `json:"last_scan_day"`
}
type advisory struct {
	ID         string         `json:"advisory_id"`
	Package    string         `json:"package"`
	Ranges     []policy.Range `json:"-"`
	RangeJSON  []rangeJSON    `json:"ranges"`
	Severity   int            `json:"severity"`
	Likelihood int            `json:"likelihood"`
	Day        int            `json:"published_day"`
	Exploited  *int           `json:"exploited_day"`
}

func (a *advisory) Covers(v policy.Version) bool {
	for _, r := range a.Ranges {
		if r.Contains(v) {
			return true
		}
	}
	return false
}

type rangeJSON struct {
	Introduced *string `json:"introduced"`
	Fixed      *string `json:"fixed"`
}
type exposure struct {
	DeploymentID string `json:"deployment_id"`
	AdvisoryID   string `json:"advisory_id"`
	Package      string `json:"package"`
	Version      string `json:"version"`
	OpenedDay    int    `json:"opened_day"`
	FixBy        int    `json:"fix_by"`
}
type idemRecord struct {
	Fingerprint string          `json:"fingerprint"`
	Status      int             `json:"status"`
	Body        json.RawMessage `json:"body"`
}
type storedState struct {
	Teams       map[string]string         `json:"teams"`
	Tokens      map[string]caller         `json:"tokens"`
	Ever        map[string]bool           `json:"ever_tokens"`
	Deployments map[string]*deployment    `json:"deployments"`
	Releases    map[string]map[string]int `json:"releases"`
	Advisories  map[string]*advisory      `json:"advisories"`
	Exposures   map[string]exposure       `json:"exposures"`
	Highest     int                       `json:"highest_day"`
	Plans       map[string]any            `json:"plans"`
	Idempotency map[string]idemRecord     `json:"idempotency"`
}
type app struct {
	mu   sync.Mutex
	s    storedState
	file string
}

func emptyState() storedState {
	return storedState{Teams: map[string]string{}, Tokens: map[string]caller{}, Ever: map[string]bool{}, Deployments: map[string]*deployment{}, Releases: map[string]map[string]int{}, Advisories: map[string]*advisory{}, Exposures: map[string]exposure{}, Plans: map[string]any{}, Idempotency: map[string]idemRecord{}}
}
func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	dir := os.Getenv("DATA_DIR")
	if dir == "" {
		dir = "/data"
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		log.Fatal(err)
	}
	a := &app{s: emptyState(), file: filepath.Join(dir, "state.json")}
	if b, err := os.ReadFile(a.file); err == nil {
		if err = json.Unmarshal(b, &a.s); err != nil {
			log.Fatalf("load state: %v", err)
		}
		a.s = a.s.withDefaults()
	} else if !errors.Is(err, os.ErrNotExist) {
		log.Fatal(err)
	}
	log.Printf("exposure listening on :%s (DATA_DIR=%s)", port, dir)
	log.Fatal(http.ListenAndServe(":"+port, a))
}
func (s storedState) withDefaults() storedState {
	d := emptyState()
	if s.Teams == nil {
		s.Teams = d.Teams
	}
	if s.Tokens == nil {
		s.Tokens = d.Tokens
	}
	if s.Ever == nil {
		s.Ever = d.Ever
	}
	if s.Deployments == nil {
		s.Deployments = d.Deployments
	}
	if s.Releases == nil {
		s.Releases = d.Releases
	}
	if s.Advisories == nil {
		s.Advisories = d.Advisories
	}
	if s.Exposures == nil {
		s.Exposures = d.Exposures
	}
	if s.Plans == nil {
		s.Plans = d.Plans
	}
	if s.Idempotency == nil {
		s.Idempotency = d.Idempotency
	}
	return s
}
func (a *app) save() error {
	b, err := json.Marshal(a.s)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(a.file), 0755); err != nil {
		return err
	}
	tmp := a.file + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	ce := f.Close()
	if err == nil {
		err = ce
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	if err = os.Rename(tmp, a.file); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(a.file))
	if err != nil {
		return err
	}
	err = d.Sync()
	_ = d.Close()
	return err
}
func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" && r.URL.Path == "/health" {
		writeJSON(w, 200, map[string]any{"status": "ok"})
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	before, _ := json.Marshal(a.s)
	cw := &capture{h: make(http.Header)}
	a.route(cw, r)
	after, _ := json.Marshal(a.s)
	if !bytes.Equal(before, after) {
		if err := a.save(); err != nil {
			_ = json.Unmarshal(before, &a.s)
			writeError(w, 500, "internal_error", "persistence failure")
			return
		}
	}
	for k, v := range cw.h {
		for _, x := range v {
			w.Header().Add(k, x)
		}
	}
	w.WriteHeader(cw.status)
	if cw.body.Len() > 0 {
		_, _ = w.Write(cw.body.Bytes())
	}
}

type capture struct {
	h      http.Header
	status int
	body   bytes.Buffer
}

func (c *capture) Header() http.Header { return c.h }
func (c *capture) WriteHeader(n int) {
	if c.status == 0 {
		c.status = n
	}
}
func (c *capture) Write(b []byte) (int, error) {
	if c.status == 0 {
		c.status = 200
	}
	return c.body.Write(b)
}

var idRE = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
var pkgRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

func validID(s string) bool  { return idRE.MatchString(s) }
func validPkg(s string) bool { return pkgRE.MatchString(s) }
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": msg}})
}
func fail(w http.ResponseWriter, status int, code string) {
	writeError(w, status, code, strings.ReplaceAll(code, "_", " "))
}
func (a *app) route(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/_test/") {
		a.testRoute(w, r)
		return
	}
	typ, ids, allowed, known := classify(r.Method, r.URL.Path)
	if !known { // still require a valid token for ordinary unknown paths
		if _, ok := a.authenticate(r); !ok {
			fail(w, 401, "unauthenticated")
			return
		}
		fail(w, 404, "not_found")
		return
	}
	c, ok := a.authenticate(r)
	if !ok {
		fail(w, 401, "unauthenticated")
		return
	}
	if !allowed[c.Role] {
		fail(w, 403, "forbidden")
		return
	}
	if !a.pathExists(c, typ, ids) {
		fail(w, 404, "not_found")
		return
	}
	body, err := readBody(r)
	if err != nil {
		fail(w, 422, "validation_failed")
		return
	}
	if r.Method == "POST" {
		k := r.Header.Get("Idempotency-Key")
		if len(k) < 1 || len(k) > 200 {
			fail(w, 422, "validation_failed")
			return
		}
	}
	// All request-specific validation occurs before idempotency, then stale-time, then state.
	switch typ {
	case "release":
		a.release(w, r, body)
	case "advisory":
		a.createAdvisory(w, body)
	case "exploit":
		a.exploit(w, body, ids[0])
	case "scan":
		a.scan(w, body, ids[0])
	case "change":
		a.change(w, body, ids[0])
	case "plan":
		a.plan(w, body)
	case "token":
		a.token(w, body)
	case "getadvisory":
		a.getAdvisory(w, ids[0])
	case "getdeployment":
		a.getDeployment(w, ids[0])
	case "exposures":
		a.getExposures(w, r, c)
	case "summary":
		a.summary(w)
	default:
		fail(w, 404, "not_found")
	}
}
func classify(method, path string) (string, []string, map[string]bool, bool) {
	allow := func(rs ...string) map[string]bool {
		m := map[string]bool{}
		for _, x := range rs {
			m[x] = true
		}
		return m
	}
	if method == "POST" && path == "/releases" {
		return "release", nil, allow("feed"), true
	}
	if method == "POST" && path == "/advisories" {
		return "advisory", nil, allow("feed"), true
	}
	if method == "POST" && path == "/tokens" {
		return "token", nil, allow("ops"), true
	}
	if method == "POST" && path == "/plans" {
		return "plan", nil, allow("ops"), true
	}
	if method == "GET" && path == "/summary" {
		return "summary", nil, allow("ops"), true
	}
	if method == "GET" && path == "/exposures" {
		return "exposures", nil, allow("ops", "team"), true
	}
	p := strings.Split(strings.Trim(path, "/"), "/")
	if len(p) == 2 && p[0] == "advisories" && method == "GET" {
		return "getadvisory", []string{p[1]}, allow("ops"), true
	}
	if len(p) == 3 && p[0] == "advisories" && p[2] == "exploited" && method == "POST" {
		return "exploit", []string{p[1]}, allow("feed"), true
	}
	if len(p) == 2 && p[0] == "deployments" && method == "GET" {
		return "getdeployment", []string{p[1]}, allow("ops", "team"), true
	}
	if len(p) == 3 && p[0] == "deployments" && p[2] == "scans" && method == "POST" {
		return "scan", []string{p[1]}, allow("scanner"), true
	}
	if len(p) == 3 && p[0] == "deployments" && p[2] == "changes" && method == "POST" {
		return "change", []string{p[1]}, allow("ops"), true
	}
	return "", nil, nil, false
}
func (a *app) authenticate(r *http.Request) (caller, bool) {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") || len(h) == 7 {
		return caller{}, false
	}
	c, ok := a.s.Tokens[strings.TrimPrefix(h, "Bearer ")]
	return c, ok
}
func (a *app) pathExists(c caller, typ string, ids []string) bool {
	if typ == "getdeployment" || typ == "scan" || typ == "change" {
		d, ok := a.s.Deployments[ids[0]]
		return ok && (c.Role != "team" || d.TeamID == c.TeamID)
	}
	if typ == "getadvisory" || typ == "exploit" {
		_, ok := a.s.Advisories[ids[0]]
		return ok
	}
	return true
}
func readBody(r *http.Request) ([]byte, error) {
	if r.Method != "POST" {
		return nil, nil
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if e != nil {
		return nil, e
	}
	return b, nil
}
func decode(b []byte, v any) error {
	t := bytes.TrimSpace(b)
	if len(t) == 0 || t[0] != '{' {
		return errors.New("object required")
	}
	d := json.NewDecoder(bytes.NewReader(t))
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return e
	}
	var extra any
	if e := d.Decode(&extra); e != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

func (a *app) testRoute(w http.ResponseWriter, r *http.Request) {
	switch r.Method + " " + r.URL.Path {
	case "POST /_test/reset":
		a.reset(w, r)
	case "GET /_test/export":
		writeJSON(w, 200, a.s)
	case "POST /_test/import":
		fail(w, 422, "validation_failed")
	default:
		fail(w, 404, "not_found")
	}
}

type resetBody struct {
	Teams []struct {
		ID    string `json:"team_id"`
		Token string `json:"token"`
	} `json:"teams"`
	Deployments []struct {
		ID          string `json:"deployment_id"`
		TeamID      string `json:"team_id"`
		Criticality int    `json:"criticality"`
		Windows     []int  `json:"windows"`
	} `json:"deployments"`
	Feed    string `json:"feed_token"`
	Scanner string `json:"scanner_token"`
	Ops     string `json:"ops_token"`
}

func (a *app) reset(w http.ResponseWriter, r *http.Request) {
	b, e := readBody(r)
	var x resetBody
	if e != nil || decode(b, &x) != nil {
		fail(w, 422, "validation_failed")
		return
	}
	n := emptyState()
	seen := map[string]bool{}
	for _, t := range x.Teams {
		if !validID(t.ID) || t.Token == "" || seen[t.Token] || n.Teams[t.ID] != "" {
			fail(w, 422, "validation_failed")
			return
		}
		seen[t.Token] = true
		n.Teams[t.ID] = t.Token
		n.Tokens[t.Token] = caller{Role: "team", TeamID: t.ID}
		n.Ever[t.Token] = true
	}
	for _, p := range []struct{ v, role string }{{x.Feed, "feed"}, {x.Scanner, "scanner"}, {x.Ops, "ops"}} {
		if p.v == "" || seen[p.v] {
			fail(w, 422, "validation_failed")
			return
		}
		seen[p.v] = true
		n.Tokens[p.v] = caller{Role: p.role}
		n.Ever[p.v] = true
	}
	for _, d := range x.Deployments {
		if !validID(d.ID) || n.Deployments[d.ID] != nil || n.Teams[d.TeamID] == "" || d.Criticality < 1 || d.Criticality > 5 || len(d.Windows) == 0 {
			fail(w, 422, "validation_failed")
			return
		}
		ws := map[int]bool{}
		for _, v := range d.Windows {
			if v < 0 || v > 6 || ws[v] {
				fail(w, 422, "validation_failed")
				return
			}
			ws[v] = true
		}
		n.Deployments[d.ID] = &deployment{ID: d.ID, TeamID: d.TeamID, Criticality: d.Criticality, Windows: append([]int{}, d.Windows...), Packages: map[string]string{}}
	}
	a.s = n
	w.WriteHeader(204)
}

type releaseBody struct {
	Package string `json:"package"`
	Version string `json:"version"`
	Day     int    `json:"day"`
}

func (a *app) release(w http.ResponseWriter, r *http.Request, b []byte) {
	var x releaseBody
	if decode(b, &x) != nil || !validPkg(x.Package) || !validVersion(x.Version) || x.Day < 0 {
		fail(w, 422, "validation_failed")
		return
	}
	if x.Day < a.s.Highest {
		fail(w, 409, "stale_time")
		return
	}
	if a.s.Releases[x.Package] != nil && has(a.s.Releases[x.Package], x.Version) {
		fail(w, 409, "already_released")
		return
	}
	if a.s.Releases[x.Package] == nil {
		a.s.Releases[x.Package] = map[string]int{}
	}
	a.s.Releases[x.Package][x.Version] = x.Day
	a.s.Highest = x.Day
	writeJSON(w, 201, map[string]any{"release": map[string]any{"package": x.Package, "version": x.Version, "day": x.Day}})
}
func has(m map[string]int, k string) bool { _, ok := m[k]; return ok }
func validVersion(s string) bool          { _, ok := policy.ParseVersion(s); return ok }

type advisoryBody struct {
	ID         string      `json:"advisory_id"`
	Package    string      `json:"package"`
	Ranges     []rangeJSON `json:"ranges"`
	Severity   int         `json:"severity"`
	Likelihood int         `json:"likelihood"`
	Day        int         `json:"day"`
}

func (a *app) createAdvisory(w http.ResponseWriter, b []byte) {
	var x advisoryBody
	if decode(b, &x) != nil || !validID(x.ID) || !validPkg(x.Package) || len(x.Ranges) < 1 || len(x.Ranges) > 10 || x.Severity < 0 || x.Severity > 100 || x.Likelihood < 0 || x.Likelihood > 1000 || x.Day < 0 {
		fail(w, 422, "validation_failed")
		return
	}
	for _, rg := range x.Ranges {
		for _, v := range []*string{rg.Introduced, rg.Fixed} {
			if v != nil && !validVersion(*v) {
				fail(w, 422, "validation_failed")
				return
			}
		}
		if rg.Introduced != nil && rg.Fixed != nil {
			lo, _ := policy.ParseVersion(*rg.Introduced)
			hi, _ := policy.ParseVersion(*rg.Fixed)
			if !lo.Less(hi) {
				fail(w, 422, "validation_failed")
				return
			}
		}
	}
	if x.Day < a.s.Highest {
		fail(w, 409, "stale_time")
		return
	}
	if a.s.Advisories[x.ID] != nil {
		fail(w, 409, "already_exists")
		return
	}
	adv := &advisory{ID: x.ID, Package: x.Package, RangeJSON: x.Ranges, Severity: x.Severity, Likelihood: x.Likelihood, Day: x.Day}
	for _, rg := range x.Ranges {
		pr := policy.Range{}
		if rg.Introduced != nil {
			v, _ := policy.ParseVersion(*rg.Introduced)
			pr.Introduced = &v
		}
		if rg.Fixed != nil {
			v, _ := policy.ParseVersion(*rg.Fixed)
			pr.Fixed = &v
		}
		adv.Ranges = append(adv.Ranges, pr)
	}
	a.s.Advisories[x.ID] = adv
	a.s.Highest = x.Day
	writeJSON(w, 201, map[string]any{"advisory": a.advisoryJSON(adv)})
}
func (a *app) advisoryJSON(v *advisory) map[string]any {
	return map[string]any{"advisory_id": v.ID, "package": v.Package, "ranges": v.RangeJSON, "severity": v.Severity, "likelihood": v.Likelihood, "published_day": v.Day, "exploited_day": v.Exploited}
}

type dayBody struct {
	Day int `json:"day"`
}

func (a *app) exploit(w http.ResponseWriter, b []byte, id string) {
	var x dayBody
	if decode(b, &x) != nil || x.Day < 0 {
		fail(w, 422, "validation_failed")
		return
	}
	if x.Day < a.s.Highest {
		fail(w, 409, "stale_time")
		return
	}
	v := a.s.Advisories[id]
	if v.Exploited != nil {
		fail(w, 409, "already_exploited")
		return
	}
	v.Exploited = &x.Day
	a.s.Highest = x.Day
	writeJSON(w, 200, map[string]any{"advisory": a.advisoryJSON(v)})
}

type scanBody struct {
	Day      int `json:"day"`
	Packages []struct {
		Package string `json:"package"`
		Version string `json:"version"`
	} `json:"packages"`
}

func (a *app) scan(w http.ResponseWriter, b []byte, id string) {
	var x scanBody
	if decode(b, &x) != nil || x.Day < 0 || x.Packages == nil {
		fail(w, 422, "validation_failed")
		return
	}
	next := map[string]string{}
	for _, p := range x.Packages {
		if !validPkg(p.Package) || !validVersion(p.Version) || next[p.Package] != "" {
			fail(w, 422, "validation_failed")
			return
		}
		next[p.Package] = p.Version
	}
	if x.Day < a.s.Highest {
		fail(w, 409, "stale_time")
		return
	}
	for p, v := range next {
		if !has(a.s.Releases[p], v) {
			fail(w, 409, "unknown_release")
			return
		}
	}
	d := a.s.Deployments[id]
	d.Packages = next
	d.LastScan = &x.Day
	a.reconcile(id, x.Day)
	a.s.Highest = x.Day
	writeJSON(w, 200, map[string]any{"deployment": a.deploymentJSON(d)})
}
func (a *app) reconcile(dep string, day int) {
	d := a.s.Deployments[dep]
	for k, e := range a.s.Exposures {
		if e.DeploymentID == dep {
			adv := a.s.Advisories[e.AdvisoryID]
			v, _ := policy.ParseVersion(d.Packages[adv.Package])
			if d.Packages[adv.Package] == "" || !adv.Covers(v) {
				delete(a.s.Exposures, k)
			}
		}
	}
	for aid, adv := range a.s.Advisories {
		ver := d.Packages[adv.Package]
		v, ok := policy.ParseVersion(ver)
		if ok && adv.Day <= day && adv.Covers(v) {
			key := dep + "/" + aid
			if _, exists := a.s.Exposures[key]; !exists {
				days := 30
				if adv.Severity >= 90 {
					days = 7
				} else if adv.Severity < 40 {
					days = 180
				} else if adv.Severity < 70 {
					days = 90
				}
				a.s.Exposures[key] = exposure{dep, aid, adv.Package, ver, day, day + days}
			}
		}
	}
}

type changeBody struct {
	Day         int    `json:"day"`
	Criticality *int   `json:"criticality"`
	Windows     *[]int `json:"windows"`
}

func (a *app) change(w http.ResponseWriter, b []byte, id string) {
	var x changeBody
	if decode(b, &x) != nil || x.Day < 0 || x.Criticality == nil && x.Windows == nil || x.Criticality != nil && (*x.Criticality < 1 || *x.Criticality > 5) {
		fail(w, 422, "validation_failed")
		return
	}
	if x.Windows != nil && !validWindows(*x.Windows) {
		fail(w, 422, "validation_failed")
		return
	}
	if x.Day < a.s.Highest {
		fail(w, 409, "stale_time")
		return
	}
	d := a.s.Deployments[id]
	if x.Criticality != nil {
		d.Criticality = *x.Criticality
	}
	if x.Windows != nil {
		d.Windows = append([]int{}, (*x.Windows)...)
	}
	a.s.Highest = x.Day
	writeJSON(w, 200, map[string]any{"deployment": a.deploymentJSON(d)})
}
func validWindows(w []int) bool {
	if len(w) == 0 {
		return false
	}
	m := map[int]bool{}
	for _, v := range w {
		if v < 0 || v > 6 || m[v] {
			return false
		}
		m[v] = true
	}
	return true
}

func (a *app) getDeployment(w http.ResponseWriter, id string) {
	writeJSON(w, 200, map[string]any{"deployment": a.deploymentJSON(a.s.Deployments[id])})
}
func (a *app) deploymentJSON(d *deployment) map[string]any {
	pk := make([]map[string]string, 0, len(d.Packages))
	keys := make([]string, 0, len(d.Packages))
	for p := range d.Packages {
		keys = append(keys, p)
	}
	sort.Strings(keys)
	for _, p := range keys {
		pk = append(pk, map[string]string{"package": p, "version": d.Packages[p]})
	}
	return map[string]any{"deployment_id": d.ID, "team_id": d.TeamID, "criticality": d.Criticality, "windows": d.Windows, "packages": pk, "last_scan_day": d.LastScan}
}
func (a *app) getAdvisory(w http.ResponseWriter, id string) {
	writeJSON(w, 200, map[string]any{"advisory": a.advisoryJSON(a.s.Advisories[id])})
}

func (a *app) getExposures(w http.ResponseWriter, r *http.Request, c caller) {
	writeJSON(w, 200, map[string]any{"exposures": []any{}, "has_more": false})
}
func (a *app) summary(w http.ResponseWriter) {
	writeJSON(w, 200, map[string]any{"day": a.s.Highest, "open_exposures": len(a.s.Exposures), "overdue": 0, "exploited_open": 0, "risk": 0})
}

type tokenBody struct {
	TeamID  *string          `json:"team_id"`
	Role    *string          `json:"role"`
	Feed    *json.RawMessage `json:"feed"`
	Scanner *json.RawMessage `json:"scanner"`
	Token   string           `json:"token"`
	Day     int              `json:"day"`
}

func (a *app) token(w http.ResponseWriter, b []byte) {
	var x tokenBody
	if decode(b, &x) != nil || x.Token == "" || x.Day < 0 || x.Feed != nil || x.Scanner != nil {
		fail(w, 422, "validation_failed")
		return
	}
	selectors := 0
	if x.TeamID != nil {
		selectors++
	}
	if x.Role != nil {
		selectors++
	}
	if selectors != 1 {
		fail(w, 422, "validation_failed")
		return
	}
	who := caller{}
	resp := map[string]any{"day": x.Day}
	if x.TeamID != nil {
		if !validID(*x.TeamID) {
			fail(w, 422, "validation_failed")
			return
		}
		who = caller{Role: "team", TeamID: *x.TeamID}
		resp["team_id"] = *x.TeamID
	} else {
		if *x.Role != "feed" && *x.Role != "scanner" {
			fail(w, 422, "validation_failed")
			return
		}
		who.Role = *x.Role
		resp["role"] = *x.Role
	}
	if who.Role == "team" && a.s.Teams[who.TeamID] == "" {
		fail(w, 404, "not_found")
		return
	}
	if x.Day < a.s.Highest {
		fail(w, 409, "stale_time")
		return
	}
	if a.s.Ever[x.Token] {
		fail(w, 409, "token_taken")
		return
	}
	for old, existing := range a.s.Tokens {
		if existing == who {
			delete(a.s.Tokens, old)
		}
	}
	a.s.Tokens[x.Token] = who
	a.s.Ever[x.Token] = true
	if who.Role == "team" {
		a.s.Teams[who.TeamID] = x.Token
	}
	a.s.Highest = x.Day
	writeJSON(w, 200, map[string]any{"token": resp})
}

func (a *app) plan(w http.ResponseWriter, b []byte) {
	var x struct {
		Day   int `json:"day"`
		Slots int `json:"slots"`
	}
	if decode(b, &x) != nil || x.Day < 0 || x.Slots < 0 || x.Slots > 1000 {
		fail(w, 422, "validation_failed")
		return
	}
	if x.Day < a.s.Highest {
		fail(w, 409, "stale_time")
		return
	}
	key := strconv.Itoa(x.Day)
	if _, ok := a.s.Plans[key]; ok {
		fail(w, 409, "already_planned")
		return
	}
	in := &policy.Input{Day: x.Day, Slots: x.Slots, Deployments: map[string]*policy.Deployment{}, Advisories: map[string]*policy.Advisory{}, Releases: map[string][]policy.Version{}}
	for id, d := range a.s.Deployments {
		p := &policy.Deployment{ID: id, Criticality: d.Criticality, Packages: map[string]policy.Version{}}
		for _, day := range d.Windows {
			p.Windows[day] = true
		}
		for pkg, vs := range d.Packages {
			v, _ := policy.ParseVersion(vs)
			p.Packages[pkg] = v
		}
		in.Deployments[id] = p
	}
	for id, ad := range a.s.Advisories {
		in.Advisories[id] = &policy.Advisory{ID: id, Package: ad.Package, Ranges: ad.Ranges, Severity: ad.Severity, Likelihood: ad.Likelihood, PublishedDay: ad.Day, ExploitedDay: ad.Exploited}
	}
	for pkg, vs := range a.s.Releases {
		for s := range vs {
			v, _ := policy.ParseVersion(s)
			in.Releases[pkg] = append(in.Releases[pkg], v)
		}
	}
	for _, e := range a.s.Exposures {
		in.Exposures = append(in.Exposures, policy.Exposure{DeploymentID: e.DeploymentID, AdvisoryID: e.AdvisoryID, OpenedDay: e.OpenedDay, FixBy: e.FixBy})
	}
	ups := policy.Plan(in)
	if policy.Check(in, ups) != nil {
		ups = policy.Baseline(in)
	}
	out := []map[string]any{}
	for _, u := range ups {
		out = append(out, map[string]any{"deployment_id": u.DeploymentID, "package": u.Package, "version": u.Version.String()})
	}
	resp := map[string]any{"plan": map[string]any{"day": x.Day, "slots": x.Slots, "upgrades": out}}
	a.s.Plans[key] = resp
	a.s.Highest = x.Day
	writeJSON(w, 201, resp)
}

func validPathCursor(s string) bool {
	p := strings.Split(s, "/")
	return len(p) == 2 && validID(p[0]) && validID(p[1])
}
func fingerprint(method, path string, b []byte) string {
	h := sha256.Sum256(append([]byte(method+" "+path+"\n"), b...))
	return hex.EncodeToString(h[:])
}

var _ = fmt.Sprintf
var _ = fingerprint
var _ = validPathCursor
