package main

import (
	"bytes"
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/big"
	"math/bits"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"exposure/policy"
	"exposure/version"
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
type deploymentSnapshot struct {
	Criticality int   `json:"criticality"`
	Windows     []int `json:"windows"`
}
type advisory struct {
	ID              string            `json:"advisory_id"`
	Ecosystem       string            `json:"ecosystem"`
	Package         string            `json:"package"`
	Ranges          []policy.Range    `json:"-"`
	RangeJSON       []rangeJSON       `json:"ranges"`
	Severity        int               `json:"severity"`
	Likelihood      int               `json:"likelihood"`
	Day             int               `json:"published_day"`
	Exploited       *int              `json:"exploited_day"`
	ExploitedSeq    uint64            `json:"exploited_seq,omitempty"`
	AmendedDay      *int              `json:"amended_day"`
	WithdrawnDay    *int              `json:"withdrawn_day"`
	Amendments      []amendmentRecord `json:"amendments,omitempty"`
	InitialRanges   []rangeJSON       `json:"initial_ranges,omitempty"`
	InitialSeverity int               `json:"initial_severity,omitempty"`
	PublishedSeq    uint64            `json:"published_seq,omitempty"`
	WithdrawnSeq    uint64            `json:"withdrawn_seq,omitempty"`
}
type amendmentRecord struct {
	Day      int         `json:"day"`
	Sequence uint64      `json:"sequence,omitempty"`
	Ranges   []rangeJSON `json:"ranges,omitempty"`
	Severity *int        `json:"severity,omitempty"`
}
type requirementRange struct {
	Introduced *string `json:"introduced"`
	Fixed      *string `json:"fixed"`
}
type requirementBody struct {
	Package string           `json:"package"`
	Range   requirementRange `json:"range"`
}
type releaseRecord struct {
	PackageKey string            `json:"package_key"`
	Version    string            `json:"version"`
	Day        int               `json:"day"`
	Requires   []requirementBody `json:"requires"`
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
	DeploymentID  string `json:"deployment_id"`
	AdvisoryID    string `json:"advisory_id"`
	Ecosystem     string `json:"ecosystem"`
	Package       string `json:"package"`
	Version       string `json:"version"`
	OpenedDay     int    `json:"opened_day"`
	FixBy         int    `json:"fix_by"`
	ClosedDay     *int   `json:"closed_day,omitempty"`
	AcceptedUntil *int   `json:"accepted_until"`
}
type acceptanceRecord struct {
	DeploymentID string `json:"deployment_id"`
	AdvisoryID   string `json:"advisory_id"`
	From         int    `json:"from"`
	Until        int    `json:"until"`
	Sequence     uint64 `json:"sequence,omitempty"`
}
type knownEvent struct {
	Day      int    `json:"day"`
	Sequence uint64 `json:"sequence"`
}
type scanRecord struct {
	DeploymentID string            `json:"deployment_id"`
	Day          int               `json:"day"`
	Sequence     uint64            `json:"sequence,omitempty"`
	Packages     map[string]string `json:"packages"`
}
type changeRecord struct {
	DeploymentID string `json:"deployment_id"`
	Day          int    `json:"day"`
	Sequence     uint64 `json:"sequence,omitempty"`
	Criticality  *int   `json:"criticality,omitempty"`
	Windows      *[]int `json:"windows,omitempty"`
}
type idemRecord struct {
	Fingerprint string `json:"fingerprint"`
	Status      int    `json:"status"`
	Body        []byte `json:"body"`
}
type storedState struct {
	SchemaVersion      int                           `json:"schema_version,omitempty"`
	Teams              map[string]string             `json:"teams"`
	Tokens             map[string]caller             `json:"tokens"`
	Ever               map[string]bool               `json:"ever_tokens"`
	Deployments        map[string]*deployment        `json:"deployments"`
	InitialDeployments map[string]deploymentSnapshot `json:"initial_deployments,omitempty"`
	Releases           map[string]map[string]int     `json:"releases"`
	ReleaseRecords     []releaseRecord               `json:"release_records,omitempty"`
	Yanks              map[string]bool               `json:"yanks"`
	Freezes            []freezeRecord                `json:"freezes"`
	Advisories         map[string]*advisory          `json:"advisories"`
	Exposures          map[string]exposure           `json:"exposures"`
	ExposureHistory    []exposure                    `json:"exposure_history"`
	Scans              []scanRecord                  `json:"scans"`
	Changes            []changeRecord                `json:"changes"`
	Highest            int                           `json:"highest_day"`
	Plans              map[string]json.RawMessage    `json:"plans"`
	Idempotency        map[string]idemRecord         `json:"idempotency"`
	AsOfFloor          int                           `json:"as_of_floor,omitempty"`
	ScanFloor          int                           `json:"scan_floor,omitempty"`
	Acceptances        []acceptanceRecord            `json:"acceptances,omitempty"`
	MomentSequence     uint64                        `json:"moment_sequence,omitempty"`
	KnownEvents        []knownEvent                  `json:"known_events,omitempty"`
}
type freezeRecord struct {
	DeploymentID string `json:"deployment_id"`
	From         int    `json:"from"`
	Until        int    `json:"until"`
	Day          int    `json:"day"`
}
type app struct {
	mu                     sync.RWMutex
	s                      storedState
	file                   string
	wal                    *os.File
	seq                    uint64
	snapshotSeq            uint64
	compactBytes           int64
	compactOps             uint64
	compactMinInterval     time.Duration
	compactRequests        chan struct{}
	compactStop            chan struct{}
	compactDone            chan struct{}
	writes                 chan *writeJob
	stop                   chan struct{}
	stopped                chan struct{}
	exposureHistoryByPair  map[exposurePairKey][]exposure
	exposurePairIDs        map[exposurePairKey]uint32
	exposurePairsByID      []exposurePairKey
	exposurePairBitsByDay  [][]uint64
	exposurePairIndexDay   int
	scansByDeployment      map[string][]int
	scansByPackage         map[deploymentPackageKey][]int
	deploymentsByPkg       map[string]map[string]struct{}
	advisoriesByPkg        map[string][]string
	acceptancesByPair      map[exposurePairKey][]acceptanceRecord
	scanPackagesByDeploy   map[string]map[string]struct{}
	recoveringWAL          bool
	summaryMu              sync.Mutex
	summaryCache           []summaryPoint
	summaryCacheReady      bool
	readSnapshotMu         sync.Mutex
	readSnapshot           *app
	readSnapshotSeq        uint64
	readSnapshotFull       bool
	readSlots              chan struct{}
	knownWorldMu           sync.Mutex
	knownWorldStore        *knownWorldStore
	knownEpoch             uint64
	knownWorldBuilds       atomic.Uint64
	viewMu                 sync.Mutex
	viewCache              map[string]cachedView
	viewCacheOrder         []string
	viewCacheBytes         int
	viewFlights            map[string]*viewFlight
	asOfMemoMu             sync.Mutex
	asOfMemoStore          *asOfMemoStore
	asOfMemoBuilds         atomic.Uint64
	asOfMemoHits           atomic.Uint64
	asOfMemoJoins          atomic.Uint64
	asOfMemoEvictions      atomic.Uint64
	asOfMemoBuildNanos     atomic.Uint64
	asOfMemoSummaryBuilds  atomic.Uint64
	asOfMemoSummaryNanos   atomic.Uint64
	asOfMemoActiveRequests atomic.Int64
	asOfPrewarmMu          sync.Mutex
	asOfPrewarmEnabled     bool
	asOfPrewarmPending     bool
	asOfPrewarmStarted     bool
}

const maxAsOfMemoBytes = 128 << 20

type asOfMemoEntry struct {
	rows         []exposure
	bytes        int
	summaryMu    sync.Mutex
	summaryReady bool
	summary      summaryTotals
}

type asOfMemoItem struct {
	day   int
	entry *asOfMemoEntry
}

type asOfMemoFlight struct {
	done  chan struct{}
	entry *asOfMemoEntry
}

type asOfMemoStore struct {
	mu      sync.Mutex
	entries map[int]*list.Element
	order   *list.List
	flights map[int]*asOfMemoFlight
	days    map[int]struct{}
	bytes   int
}

type knownWorld struct {
	rows  []exposure
	bytes int
}

type knownWorldEntry struct {
	key   knownWorldKey
	world *knownWorld
}

type knownWorldKey struct {
	epoch  uint64
	day    int
	cutoff uint64
}

type knownWorldFlight struct {
	done  chan struct{}
	world *knownWorld
}

type knownWorldStore struct {
	mu      sync.Mutex
	entries map[knownWorldKey]*list.Element
	order   *list.List
	flights map[knownWorldKey]*knownWorldFlight
	bytes   int
}

type cachedView struct {
	response *capture
	bytes    int
}

type viewFlight struct {
	done     chan struct{}
	response *capture
}

const (
	maxReadSnapshotBytes = 128 << 20
	maxViewCacheBytes    = 16 << 20
	maxKnownWorldBytes   = 256 << 20
)

type deploymentPackageKey struct {
	deployment string
	packageKey string
}
type exposurePairKey struct {
	deployment string
	advisory   string
}

func emptyState() storedState {
	return storedState{SchemaVersion: 4, Teams: map[string]string{}, Tokens: map[string]caller{}, Ever: map[string]bool{}, Deployments: map[string]*deployment{}, InitialDeployments: map[string]deploymentSnapshot{}, Releases: map[string]map[string]int{}, ReleaseRecords: []releaseRecord{}, Yanks: map[string]bool{}, Freezes: []freezeRecord{}, Advisories: map[string]*advisory{}, Exposures: map[string]exposure{}, ExposureHistory: []exposure{}, Scans: []scanRecord{}, Changes: []changeRecord{}, Plans: map[string]json.RawMessage{}, Idempotency: map[string]idemRecord{}, Acceptances: []acceptanceRecord{}}
}

func exposureKey(deploymentID, advisoryID string) string {
	return deploymentID + "/" + advisoryID
}
func (a *app) nextMoment() uint64 {
	a.s.MomentSequence++
	return a.s.MomentSequence
}

// rebuildHistoryIndexes reconstructs runtime-only indexes after snapshot/import restore.
func (a *app) rebuildHistoryIndexes() {
	a.exposureHistoryByPair = make(map[exposurePairKey][]exposure)
	for _, e := range a.s.ExposureHistory {
		pair := exposurePairKey{deployment: e.DeploymentID, advisory: e.AdvisoryID}
		a.exposureHistoryByPair[pair] = append(a.exposureHistoryByPair[pair], e)
	}
	a.rebuildExposurePairDayIndex()
	a.scansByDeployment = make(map[string][]int, len(a.s.Deployments))
	a.scansByPackage = make(map[deploymentPackageKey][]int)
	a.scanPackagesByDeploy = make(map[string]map[string]struct{}, len(a.s.Deployments))
	a.deploymentsByPkg = make(map[string]map[string]struct{})
	a.advisoriesByPkg = make(map[string][]string, len(a.s.Advisories))
	a.acceptancesByPair = make(map[exposurePairKey][]acceptanceRecord, len(a.s.Acceptances))
	for _, acceptance := range a.s.Acceptances {
		pair := exposurePairKey{deployment: acceptance.DeploymentID, advisory: acceptance.AdvisoryID}
		a.acceptancesByPair[pair] = append(a.acceptancesByPair[pair], acceptance)
	}
	for i, scan := range a.s.Scans {
		a.scansByDeployment[scan.DeploymentID] = append(a.scansByDeployment[scan.DeploymentID], i)
		for pkg := range scan.Packages {
			if a.scanPackagesByDeploy[scan.DeploymentID] == nil {
				a.scanPackagesByDeploy[scan.DeploymentID] = make(map[string]struct{})
			}
			a.scanPackagesByDeploy[scan.DeploymentID][pkg] = struct{}{}
			if a.deploymentsByPkg[pkg] == nil {
				a.deploymentsByPkg[pkg] = make(map[string]struct{})
			}
			a.deploymentsByPkg[pkg][scan.DeploymentID] = struct{}{}
		}
	}
	for dep, d := range a.s.Deployments {
		for pkg := range d.Packages {
			if a.deploymentsByPkg[pkg] == nil {
				a.deploymentsByPkg[pkg] = make(map[string]struct{})
			}
			a.deploymentsByPkg[pkg][dep] = struct{}{}
		}
	}
	for id, adv := range a.s.Advisories {
		pkg := packageKey(ecosystemField(adv.Ecosystem), adv.Package)
		a.advisoriesByPkg[pkg] = append(a.advisoriesByPkg[pkg], id)
	}
	for pkg := range a.advisoriesByPkg {
		sort.Strings(a.advisoriesByPkg[pkg])
	}
	for dep, indexes := range a.scansByDeployment {
		sort.SliceStable(indexes, func(i, j int) bool {
			left, right := a.s.Scans[indexes[i]], a.s.Scans[indexes[j]]
			if left.Day != right.Day {
				return left.Day < right.Day
			}
			return left.Sequence < right.Sequence
		})
		a.indexScansForPackages(dep, indexes)
	}
}

// rebuildExposurePairDayIndex builds a compact day-to-open-pair bitmap. A plain
// historical read previously visited every pair ever seen, even when only a
// fraction were open on the requested day. Bitmaps let the read visit only the
// active pairs after a word-level scan, and avoid allocating a map per request.
func (a *app) rebuildExposurePairDayIndex() {
	a.exposurePairIDs = make(map[exposurePairKey]uint32, len(a.exposureHistoryByPair))
	a.exposurePairsByID = make([]exposurePairKey, 0, len(a.exposureHistoryByPair))
	for pair := range a.exposureHistoryByPair {
		a.exposurePairIDs[pair] = uint32(len(a.exposurePairsByID))
		a.exposurePairsByID = append(a.exposurePairsByID, pair)
	}
	a.exposurePairBitsByDay = make([][]uint64, a.s.Highest+1)
	words := (len(a.exposurePairsByID) + 63) / 64
	for day := range a.exposurePairBitsByDay {
		a.exposurePairBitsByDay[day] = make([]uint64, words)
	}
	for pair, segments := range a.exposureHistoryByPair {
		id := a.exposurePairIDs[pair]
		a.setExposurePairTimeline(id, segments, true)
	}
	a.exposurePairIndexDay = a.s.Highest
}

func (a *app) ensureExposurePairDay(day int) {
	if day < 0 {
		return
	}
	words := (len(a.exposurePairsByID) + 63) / 64
	for len(a.exposurePairBitsByDay) <= day {
		a.exposurePairBitsByDay = append(a.exposurePairBitsByDay, make([]uint64, words))
	}
	for i := range a.exposurePairBitsByDay {
		if len(a.exposurePairBitsByDay[i]) < words {
			a.exposurePairBitsByDay[i] = append(a.exposurePairBitsByDay[i], make([]uint64, words-len(a.exposurePairBitsByDay[i]))...)
		}
	}
}

func (a *app) setExposurePairRange(id uint32, start, end int, active bool) {
	if start < 0 {
		start = 0
	}
	if end > a.s.Highest+1 {
		end = a.s.Highest + 1
	}
	if start >= end {
		return
	}
	if end-1 >= len(a.exposurePairBitsByDay) {
		a.ensureExposurePairDay(end - 1)
	}
	mask := uint64(1) << (id % 64)
	word := id / 64
	for day := start; day < end; day++ {
		if active {
			a.exposurePairBitsByDay[day][word] |= mask
		} else {
			a.exposurePairBitsByDay[day][word] &^= mask
		}
	}
}

func (a *app) setExposurePairTimeline(id uint32, segments []exposure, active bool) {
	var previous exposure
	hasPrevious := false
	for _, e := range segments {
		start := e.OpenedDay
		if hasPrevious && previous.OpenedDay == e.OpenedDay && previous.ClosedDay != nil {
			start = *previous.ClosedDay
		}
		end := a.s.Highest + 1
		if e.ClosedDay != nil {
			end = *e.ClosedDay
		}
		a.setExposurePairRange(id, start, end, active)
		previous = e
		hasPrevious = true
	}
}

func (a *app) exposurePairID(pair exposurePairKey) uint32 {
	if a.exposurePairIDs == nil {
		a.exposurePairIDs = make(map[exposurePairKey]uint32)
	}
	if id, ok := a.exposurePairIDs[pair]; ok {
		return id
	}
	id := uint32(len(a.exposurePairsByID))
	a.exposurePairIDs[pair] = id
	a.exposurePairsByID = append(a.exposurePairsByID, pair)
	if !a.recoveringWAL {
		a.ensureExposurePairDay(a.s.Highest)
	}
	return id
}

// extendExposurePairDayIndex runs after a successful write. Only currently
// open pairs can gain membership on newly accepted days; closed timelines are
// updated directly when their affected pair is rebuilt.
func (a *app) extendExposurePairDayIndex() {
	if a.exposurePairIDs == nil {
		a.rebuildExposurePairDayIndex()
		return
	}
	if a.s.Highest <= a.exposurePairIndexDay {
		return
	}
	start := a.exposurePairIndexDay + 1
	a.ensureExposurePairDay(a.s.Highest)
	for _, e := range a.s.Exposures {
		pair := exposurePairKey{deployment: e.DeploymentID, advisory: e.AdvisoryID}
		id := a.exposurePairID(pair)
		a.setExposurePairRange(id, start, a.s.Highest+1, true)
	}
	a.exposurePairIndexDay = a.s.Highest
}

// indexScansForPackages keeps every scan after a package first appears in the
// deployment timeline. Which scans are transitions depends on the known cutoff:
// a chronologically preceding scan may be excluded by acceptance sequence, so
// a later scan that is redundant in the full timeline can still establish the
// package version in a known prefix.
func (a *app) indexScansForPackages(dep string, indexes []int) {
	seen := map[string]struct{}{}
	for _, index := range indexes {
		scan := a.s.Scans[index]
		for pkg := range scan.Packages {
			seen[pkg] = struct{}{}
		}
		for pkg := range seen {
			key := deploymentPackageKey{deployment: dep, packageKey: pkg}
			a.scansByPackage[key] = append(a.scansByPackage[key], index)
		}
	}
}

func (a *app) invalidateSummaryCache() {
	a.summaryMu.Lock()
	a.summaryCache = nil
	a.summaryCacheReady = false
	a.summaryMu.Unlock()
}

func (a *app) sharedAsOfMemoStore() *asOfMemoStore {
	a.asOfMemoMu.Lock()
	defer a.asOfMemoMu.Unlock()
	if a.asOfMemoStore == nil {
		a.asOfMemoStore = &asOfMemoStore{
			entries: make(map[int]*list.Element),
			order:   list.New(),
			flights: make(map[int]*asOfMemoFlight),
			days:    make(map[int]struct{}),
		}
	}
	return a.asOfMemoStore
}

// memoizedAsOf returns immutable, sorted interval rows for one historical day.
// Derived fields and filters are applied at read time; writes invalidate only
// days they can affect.
func (a *app) memoizedAsOf(day int) *asOfMemoEntry {
	return a.memoizedAsOfWithEviction(day, true)
}

func (a *app) memoizedAsOfWithEviction(day int, allowEviction bool) *asOfMemoEntry {
	store := a.sharedAsOfMemoStore()
	store.mu.Lock()
	if element := store.entries[day]; element != nil {
		store.order.MoveToFront(element)
		entry := element.Value.(asOfMemoItem).entry
		a.asOfMemoHits.Add(1)
		store.mu.Unlock()
		return entry
	}
	if flight := store.flights[day]; flight != nil {
		a.asOfMemoJoins.Add(1)
		store.mu.Unlock()
		<-flight.done
		return flight.entry
	}
	flight := &asOfMemoFlight{done: make(chan struct{})}
	store.flights[day] = flight
	store.mu.Unlock()

	started := time.Now()
	entry := a.buildAsOfMemo(day)
	duration := time.Since(started)
	a.asOfMemoBuildNanos.Add(uint64(duration))
	if os.Getenv("WRITE_TIMING") == "1" {
		log.Printf("as_of memo build day=%d rows=%d duration=%s bytes=%d", day, len(entry.rows), duration, entry.bytes)
	}
	store.mu.Lock()
	flight.entry = entry
	store.days[day] = struct{}{}
	if entry.bytes <= maxAsOfMemoBytes && (allowEviction || store.bytes+entry.bytes <= maxAsOfMemoBytes) {
		for store.bytes+entry.bytes > maxAsOfMemoBytes && store.order.Len() > 0 {
			oldest := store.order.Back()
			item := oldest.Value.(asOfMemoItem)
			store.bytes -= item.entry.bytes
			delete(store.entries, item.day)
			store.order.Remove(oldest)
			a.asOfMemoEvictions.Add(1)
		}
		item := store.order.PushFront(asOfMemoItem{day: day, entry: entry})
		store.entries[day] = item
		store.bytes += entry.bytes
	}
	delete(store.flights, day)
	close(flight.done)
	store.mu.Unlock()
	return entry
}

func (a *app) asOfMemoCached(day int) bool {
	store := a.sharedAsOfMemoStore()
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.entries[day] != nil
}

func (a *app) readSlotChannel() chan struct{} {
	a.readSnapshotMu.Lock()
	defer a.readSnapshotMu.Unlock()
	if a.readSlots == nil {
		limit := runtime.GOMAXPROCS(0)
		if limit < 1 {
			limit = 1
		}
		if limit > 8 {
			limit = 8
		}
		a.readSlots = make(chan struct{}, limit)
	}
	return a.readSlots
}

func (a *app) scheduleAsOfPrewarm() {
	a.asOfPrewarmMu.Lock()
	if !a.asOfPrewarmEnabled {
		a.asOfPrewarmMu.Unlock()
		return
	}
	a.asOfPrewarmPending = true
	if a.asOfPrewarmStarted {
		a.asOfPrewarmMu.Unlock()
		return
	}
	a.asOfPrewarmStarted = true
	a.asOfPrewarmMu.Unlock()
	go a.runAsOfPrewarm()
}

func (a *app) runAsOfPrewarm() {
	for {
		a.asOfPrewarmMu.Lock()
		a.asOfPrewarmPending = false
		a.asOfPrewarmMu.Unlock()
		a.prewarmAsOfDays()
		a.asOfPrewarmMu.Lock()
		if a.asOfPrewarmPending {
			a.asOfPrewarmMu.Unlock()
			continue
		}
		a.asOfPrewarmStarted = false
		a.asOfPrewarmMu.Unlock()
		return
	}
}

const asOfPrewarmHeapLimit = 1 << 30

func (a *app) prewarmAsOfDays() {
	for {
		if a.asOfMemoActiveRequests.Load() != 0 {
			time.Sleep(25 * time.Millisecond)
			continue
		}
		var memory runtime.MemStats
		runtime.ReadMemStats(&memory)
		if memory.HeapAlloc >= asOfPrewarmHeapLimit {
			return
		}
		store := a.sharedAsOfMemoStore()
		store.mu.Lock()
		cacheBytes := store.bytes
		store.mu.Unlock()
		if cacheBytes >= maxAsOfMemoBytes*7/8 {
			return
		}
		a.mu.RLock()
		highest, floor := a.s.Highest, a.s.AsOfFloor
		a.mu.RUnlock()
		if highest-1 < floor {
			return
		}
		restart := false
		for day := highest - 1; day >= floor; day-- {
			if a.asOfMemoActiveRequests.Load() != 0 {
				restart = true
				break
			}
			if a.asOfMemoCached(day) {
				continue
			}
			slots := a.readSlotChannel()
			select {
			case slots <- struct{}{}:
			default:
				restart = true
			}
			if restart {
				break
			}
			if a.asOfMemoActiveRequests.Load() != 0 {
				<-slots
				restart = true
				break
			}
			a.mu.RLock()
			if a.asOfMemoActiveRequests.Load() == 0 && day < a.s.Highest && day >= a.s.AsOfFloor && !a.asOfMemoCached(day) {
				a.memoizedAsOfWithEviction(day, false)
			}
			a.mu.RUnlock()
			<-slots
			store.mu.Lock()
			cacheBytes = store.bytes
			store.mu.Unlock()
			if cacheBytes >= maxAsOfMemoBytes*7/8 {
				return
			}
			if a.asOfMemoActiveRequests.Load() != 0 {
				restart = true
				break
			}
		}
		if !restart {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func (a *app) logAsOfMemoStats() {
	store := a.sharedAsOfMemoStore()
	store.mu.Lock()
	bytesUsed, entries, distinctDays := store.bytes, len(store.entries), len(store.days)
	store.mu.Unlock()
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	builds := a.asOfMemoBuilds.Load()
	var avgBuild time.Duration
	if builds > 0 {
		avgBuild = time.Duration(a.asOfMemoBuildNanos.Load() / builds)
	}
	log.Printf("as_of memo stats builds=%d joins=%d hits=%d evictions=%d summary_builds=%d summary_build_time=%s bytes=%d entries=%d distinct_days_built=%d avg_build=%s heap=%d", builds, a.asOfMemoJoins.Load(), a.asOfMemoHits.Load(), a.asOfMemoEvictions.Load(), a.asOfMemoSummaryBuilds.Load(), time.Duration(a.asOfMemoSummaryNanos.Load()), bytesUsed, entries, distinctDays, avgBuild, memory.HeapAlloc)
}

func (a *app) buildAsOfMemo(day int) *asOfMemoEntry {
	a.asOfMemoBuilds.Add(1)
	rows := a.exposureIntervalsAt(day)
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].DeploymentID != rows[j].DeploymentID {
			return rows[i].DeploymentID < rows[j].DeploymentID
		}
		return rows[i].AdvisoryID < rows[j].AdvisoryID
	})
	// Include conservative per-row allowance for the exposure struct, slice
	// storage, and the map/list bookkeeping owned by the bounded LRU.
	// Reserve room for one lazy summary and its synchronization state in the cap.
	entry := &asOfMemoEntry{rows: rows, bytes: 320 + len(rows)*256}
	for _, row := range rows {
		entry.bytes += len(row.DeploymentID) + len(row.AdvisoryID) + len(row.Ecosystem) + len(row.Package) + len(row.Version)
	}
	return entry
}

func (a *app) invalidateAsOfMemoFrom(day int) {
	store := a.sharedAsOfMemoStore()
	store.mu.Lock()
	for cachedDay, element := range store.entries {
		if cachedDay >= day {
			item := element.Value.(asOfMemoItem)
			store.bytes -= item.entry.bytes
			delete(store.entries, cachedDay)
			store.order.Remove(element)
		}
	}
	store.mu.Unlock()
}

func (a *app) clearAsOfMemo() {
	store := a.sharedAsOfMemoStore()
	store.mu.Lock()
	store.entries = make(map[int]*list.Element)
	store.order.Init()
	store.bytes = 0
	store.mu.Unlock()
}

func minAsOfDayForWrite(typ string, body []byte) (int, bool) {
	switch typ {
	case "release", "yank", "advisory", "amendment", "withdrawal", "scan", "change":
		var x dayBody
		if json.Unmarshal(body, &x) != nil || x.Day < 0 {
			return 0, true
		}
		return x.Day, true
	case "acceptance":
		var x acceptanceBody
		if json.Unmarshal(body, &x) != nil || x.Day < 0 {
			return 0, true
		}
		return x.Day, true
	case "exploit":
		var x exploitBody
		if json.Unmarshal(body, &x) != nil || x.Day < 0 {
			return 0, true
		}
		if x.Since != nil && *x.Since < x.Day {
			return *x.Since, true
		}
		return x.Day, true
	case "plan", "token", "freeze":
		return 0, false
	default:
		// Unknown state-changing routes conservatively invalidate every day.
		return 0, true
	}
}

func packageKey(ecosystem, name string) string { return ecosystem + "/" + name }
func splitPackageKey(key string) (string, string, bool) {
	i := strings.IndexByte(key, '/')
	if i < 0 {
		return "plain", key, validPkg(key)
	}
	e, p := key[:i], key[i+1:]
	return e, p, version.ValidEcosystem(version.Ecosystem(e)) && validPkg(p)
}
func yankedKey(pkg, text string) string { return pkg + "\x00" + text }
func ecosystemField(v string) string {
	if v == "" {
		return "plain"
	}
	return v
}
func optionalEcosystemValid(fields map[string]json.RawMessage) bool {
	raw, ok := fields["ecosystem"]
	if !ok {
		return true
	}
	var e string
	if len(bytes.TrimSpace(raw)) == 0 || bytes.TrimSpace(raw)[0] != '"' || json.Unmarshal(raw, &e) != nil {
		return false
	}
	return version.ValidEcosystem(version.Ecosystem(e))
}
func main() {
	startupStarted := time.Now()
	debug.SetMemoryLimit(1536 << 20)
	debug.SetGCPercent(50)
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
	a, err := openApp(dir)
	if err != nil {
		log.Fatalf("load state: %v", err)
	}
	log.Printf("exposure listening on :%s (DATA_DIR=%s)", port, dir)
	a.asOfPrewarmEnabled = true
	a.scheduleAsOfPrewarm()
	server := &http.Server{Addr: ":" + port, Handler: a}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	if os.Getenv("WRITE_TIMING") == "1" {
		log.Printf("startup phase=health_ready duration=%s", time.Since(startupStarted))
	}
	errors := make(chan error, 1)
	go func() { errors <- server.Serve(listener) }()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGUSR1, syscall.SIGTERM, os.Interrupt)
	defer signal.Stop(signals)
	for {
		select {
		case sig := <-signals:
			a.logAsOfMemoStats()
			if sig == syscall.SIGUSR1 {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := server.Shutdown(ctx); err != nil {
				log.Printf("server shutdown: %v", err)
			}
			cancel()
			if err := a.close(); err != nil {
				log.Printf("close state: %v", err)
			}
			return
		case err := <-errors:
			a.logAsOfMemoStats()
			if err != nil && err != http.ErrServerClosed {
				log.Fatal(err)
			}
			return
		}
	}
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
	if s.InitialDeployments == nil {
		s.InitialDeployments = d.InitialDeployments
	}
	if s.Releases == nil {
		s.Releases = d.Releases
	}
	if s.ReleaseRecords == nil {
		s.ReleaseRecords = d.ReleaseRecords
	}
	if s.Yanks == nil {
		s.Yanks = d.Yanks
	}
	if s.Freezes == nil {
		s.Freezes = d.Freezes
	}
	if s.Advisories == nil {
		s.Advisories = d.Advisories
	}
	if s.Exposures == nil {
		s.Exposures = d.Exposures
	}
	if s.ExposureHistory == nil {
		s.ExposureHistory = d.ExposureHistory
	}
	if s.Scans == nil {
		s.Scans = d.Scans
	}
	if s.Changes == nil {
		s.Changes = d.Changes
	}
	if s.Plans == nil {
		s.Plans = d.Plans
	}
	if s.Idempotency == nil {
		s.Idempotency = d.Idempotency
	}
	if s.Acceptances == nil {
		s.Acceptances = d.Acceptances
	}
	if s.KnownEvents == nil {
		s.KnownEvents = d.KnownEvents
	}
	return s
}
func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" && r.URL.Path == "/health" {
		writeJSON(w, 200, map[string]any{"status": "ok"})
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/dashboard" {
		serveDashboard(w)
		return
	}
	a.asOfMemoActiveRequests.Add(1)
	defer a.asOfMemoActiveRequests.Add(-1)
	if r.Method == http.MethodGet {
		a.serveSnapshotGET(w, r)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	if err != nil {
		fail(w, 422, "validation_failed")
		return
	}
	job := &writeJob{method: r.Method, target: r.URL.RequestURI(), header: r.Header.Clone(), body: body, done: make(chan *capture, 1)}
	select {
	case a.writes <- job:
	case <-a.stop:
		writeError(w, 503, "unavailable", "service stopping")
		return
	}
	writeCapture(w, <-job.done)
}

func (a *app) serveSnapshotGET(w http.ResponseWriter, r *http.Request) {
	a.sharedKnownWorldStore()
	if r.URL.Path == "/_test/export" {
		snapshot, generation, err := a.snapshotForRead(true)
		if err != nil {
			fail(w, http.StatusServiceUnavailable, "unavailable")
			return
		}
		key := a.viewKey(generation, r)
		if cached := a.cachedView(key); cached != nil {
			writeCapture(w, cached)
			return
		}
		response := &capture{h: make(http.Header)}
		snapshot.route(response, r)
		writeCapture(w, response)
		return
	}

	query := r.URL.Query()
	needsReplay := (r.URL.Path == "/summary" || r.URL.Path == "/exposures") && (query.Has("as_of") || query.Has("known"))
	for {
		heldSlot := false
		a.mu.RLock()
		generation := a.seq
		key := a.viewKey(generation, r)
		if cached := a.cachedView(key); cached != nil {
			a.mu.RUnlock()
			writeCapture(w, cached)
			return
		}
		flight, owner := a.beginViewFlight(key)
		if !owner {
			a.mu.RUnlock()
			select {
			case <-flight.done:
				if flight.response != nil {
					writeCapture(w, flight.response)
					return
				}
				continue
			case <-r.Context().Done():
				return
			}
		}

		needsSlot := needsReplay
		if needsSlot && query.Has("known") {
			values := query["known"]
			asOfValues := query["as_of"]
			if len(values) == 1 && len(asOfValues) == 1 && regexp.MustCompile(`^[0-9]+$`).MatchString(values[0]) && regexp.MustCompile(`^[0-9]+$`).MatchString(asOfValues[0]) {
				day, dayErr := strconv.Atoi(asOfValues[0])
				cutoff := a.knownCutoff(r)
				if dayErr == nil && cutoff != ^uint64(0) && a.knownWorldCached(day, cutoff) {
					needsSlot = false
				}
			}
		} else if needsSlot && query.Has("as_of") && !query.Has("known") {
			values := query["as_of"]
			if len(values) == 1 && regexp.MustCompile(`^[0-9]+$`).MatchString(values[0]) {
				day, dayErr := strconv.Atoi(values[0])
				if dayErr == nil && day < a.s.Highest && day >= a.s.AsOfFloor && a.asOfMemoCached(day) {
					needsSlot = false
				}
			}
		}
		if needsSlot {
			a.mu.RUnlock()
			slots := a.readSlotChannel()
			select {
			case slots <- struct{}{}:
				heldSlot = true
			case <-r.Context().Done():
				a.finishViewFlight(key, flight, nil)
				return
			}
			a.mu.RLock()
			if a.seq != generation {
				a.mu.RUnlock()
				<-slots
				a.finishViewFlight(key, flight, nil)
				continue
			}
		}

		response := &capture{h: make(http.Header)}
		a.route(response, r)
		a.mu.RUnlock()
		if heldSlot {
			<-a.readSlotChannel()
		}
		a.finishViewFlight(key, flight, response)
		writeCapture(w, response)
		return
	}
}

// snapshotForRead makes one immutable copy per committed write sequence. GET
// handlers then run without holding the writer's state lock.
func (a *app) snapshotForRead(full bool) (*app, uint64, error) {
	for {
		a.mu.RLock()
		generation := a.seq
		a.mu.RUnlock()

		a.readSnapshotMu.Lock()
		a.mu.RLock()
		if a.seq != generation {
			a.mu.RUnlock()
			a.readSnapshotMu.Unlock()
			continue
		}
		epoch := a.knownEpoch
		if a.readSnapshot != nil && a.readSnapshotSeq == generation && (a.readSnapshotFull || !full) {
			snapshot := a.readSnapshot
			a.mu.RUnlock()
			a.readSnapshotMu.Unlock()
			return snapshot, generation, nil
		}
		var snapshot *app
		var err error
		if full {
			stateCopy := a.s
			stateCopy.ExposureHistory = a.exposureHistoryRows()
			data, err := json.Marshal(stateCopy)
			a.mu.RUnlock()
			if err != nil {
				a.readSnapshotMu.Unlock()
				return nil, 0, err
			}
			if len(data) > maxReadSnapshotBytes {
				a.readSnapshotMu.Unlock()
				return nil, 0, errors.New("read snapshot exceeds memory limit")
			}
			var state storedState
			if err := json.Unmarshal(data, &state); err != nil {
				a.readSnapshotMu.Unlock()
				return nil, 0, err
			}
			snapshot = &app{s: state}
			snapshot.rebuildHistoryIndexes()
		} else {
			snapshot, err = a.compactReadSnapshot()
			a.mu.RUnlock()
			if err != nil {
				a.readSnapshotMu.Unlock()
				return nil, 0, err
			}
		}
		snapshot.knownEpoch = epoch
		snapshot.knownWorldStore = a.sharedKnownWorldStore()
		a.readSnapshot = snapshot
		a.readSnapshotSeq = generation
		a.readSnapshotFull = full
		a.readSnapshotMu.Unlock()
		return snapshot, generation, nil
	}
}

func (a *app) sharedKnownWorldStore() *knownWorldStore {
	a.knownWorldMu.Lock()
	defer a.knownWorldMu.Unlock()
	if a.knownWorldStore == nil {
		a.knownWorldStore = &knownWorldStore{
			entries: make(map[knownWorldKey]*list.Element),
			order:   list.New(),
			flights: make(map[knownWorldKey]*knownWorldFlight),
		}
	}
	return a.knownWorldStore
}

func (a *app) compactReadSnapshot() (*app, error) {
	if a.compactSnapshotSizeEstimate() > maxReadSnapshotBytes {
		return nil, errors.New("read snapshot exceeds memory limit")
	}
	s := emptyState()
	s.Highest, s.AsOfFloor, s.ScanFloor = a.s.Highest, a.s.AsOfFloor, a.s.ScanFloor
	s.MomentSequence = a.s.MomentSequence
	s.Tokens = make(map[string]caller, len(a.s.Tokens))
	for token, c := range a.s.Tokens {
		s.Tokens[token] = c
	}
	s.Deployments = make(map[string]*deployment, len(a.s.Deployments))
	for id, d := range a.s.Deployments {
		copy := *d
		copy.Windows = append([]int(nil), d.Windows...)
		copy.Packages = clonePackages(d.Packages)
		if d.LastScan != nil {
			v := *d.LastScan
			copy.LastScan = &v
		}
		s.Deployments[id] = &copy
	}
	s.InitialDeployments = make(map[string]deploymentSnapshot, len(a.s.InitialDeployments))
	for id, d := range a.s.InitialDeployments {
		d.Windows = append([]int(nil), d.Windows...)
		s.InitialDeployments[id] = d
	}
	s.Advisories = make(map[string]*advisory, len(a.s.Advisories))
	for id, original := range a.s.Advisories {
		copy := *original
		copy.RangeJSON = append([]rangeJSON(nil), original.RangeJSON...)
		copy.InitialRanges = append([]rangeJSON(nil), original.InitialRanges...)
		copy.Amendments = append([]amendmentRecord(nil), original.Amendments...)
		for i := range copy.Amendments {
			copy.Amendments[i].Ranges = append([]rangeJSON(nil), original.Amendments[i].Ranges...)
			if original.Amendments[i].Severity != nil {
				v := *original.Amendments[i].Severity
				copy.Amendments[i].Severity = &v
			}
		}
		if original.Exploited != nil {
			v := *original.Exploited
			copy.Exploited = &v
		}
		if original.AmendedDay != nil {
			v := *original.AmendedDay
			copy.AmendedDay = &v
		}
		if original.WithdrawnDay != nil {
			v := *original.WithdrawnDay
			copy.WithdrawnDay = &v
		}
		s.Advisories[id] = &copy
	}
	s.Exposures = make(map[string]exposure, len(a.s.Exposures))
	for key, e := range a.s.Exposures {
		s.Exposures[key] = e
	}
	s.Scans = append([]scanRecord(nil), a.s.Scans...)
	s.Changes = append([]changeRecord(nil), a.s.Changes...)
	s.ReleaseRecords = append([]releaseRecord(nil), a.s.ReleaseRecords...)
	s.Acceptances = append([]acceptanceRecord(nil), a.s.Acceptances...)
	s.KnownEvents = append([]knownEvent(nil), a.s.KnownEvents...)
	snapshot := &app{s: s}
	snapshot.scansByDeployment = cloneIndex(a.scansByDeployment)
	snapshot.scansByPackage = cloneIndex(a.scansByPackage)
	snapshot.advisoriesByPkg = cloneIndex(a.advisoriesByPkg)
	snapshot.deploymentsByPkg = make(map[string]map[string]struct{}, len(a.deploymentsByPkg))
	for pkg, deployments := range a.deploymentsByPkg {
		copy := make(map[string]struct{}, len(deployments))
		for id := range deployments {
			copy[id] = struct{}{}
		}
		snapshot.deploymentsByPkg[pkg] = copy
	}
	snapshot.exposureHistoryByPair = make(map[exposurePairKey][]exposure, len(a.exposureHistoryByPair))
	for pair, rows := range a.exposureHistoryByPair {
		snapshot.exposureHistoryByPair[pair] = rows
	}
	if snapshot.scansByDeployment == nil || snapshot.scansByPackage == nil || snapshot.advisoriesByPkg == nil || snapshot.deploymentsByPkg == nil {
		snapshot.rebuildHistoryIndexes()
	}
	return snapshot, nil
}

func (a *app) compactSnapshotSizeEstimate() int64 {
	n := int64(1024 + len(a.s.Tokens)*96 + len(a.s.Deployments)*256 + len(a.s.Advisories)*512 + len(a.s.Exposures)*160)
	n += int64(len(a.s.Scans)*32 + len(a.s.Changes)*64 + len(a.s.ReleaseRecords)*32 + len(a.s.Acceptances)*48 + len(a.s.KnownEvents)*24)
	for _, d := range a.s.Deployments {
		n += int64(len(d.Packages)*96 + len(d.Windows)*8)
	}
	for _, adv := range a.s.Advisories {
		n += int64(len(adv.RangeJSON)*48 + len(adv.InitialRanges)*48 + len(adv.Amendments)*96)
		for _, am := range adv.Amendments {
			n += int64(len(am.Ranges) * 48)
		}
	}
	for _, indexes := range a.scansByDeployment {
		n += int64(len(indexes) * 16)
	}
	for _, indexes := range a.scansByPackage {
		n += int64(len(indexes) * 24)
	}
	for _, deployments := range a.deploymentsByPkg {
		n += int64(64 + len(deployments)*32)
	}
	for _, rows := range a.exposureHistoryByPair {
		n += int64(64 + len(rows)*128)
	}
	return n
}

func cloneIndex[K comparable, V any](source map[K][]V) map[K][]V {
	if source == nil {
		return nil
	}
	copy := make(map[K][]V, len(source))
	for key, values := range source {
		copy[key] = append([]V(nil), values...)
	}
	return copy
}

func (a *app) viewKey(generation uint64, r *http.Request) string {
	auth := sha256.Sum256([]byte(r.Header.Get("Authorization")))
	return strconv.FormatUint(generation, 10) + "\x00" + r.URL.RequestURI() + "\x00" + hex.EncodeToString(auth[:])
}

func cloneCapture(source *capture) *capture {
	copy := &capture{h: source.h.Clone(), status: source.status}
	copy.body.Write(source.body.Bytes())
	return copy
}

func (a *app) cachedView(key string) *capture {
	a.viewMu.Lock()
	defer a.viewMu.Unlock()
	if entry, ok := a.viewCache[key]; ok {
		return cloneCapture(entry.response)
	}
	return nil
}

func (a *app) beginViewFlight(key string) (*viewFlight, bool) {
	a.viewMu.Lock()
	defer a.viewMu.Unlock()
	if a.viewCache == nil {
		a.viewCache = make(map[string]cachedView)
	}
	if a.viewFlights == nil {
		a.viewFlights = make(map[string]*viewFlight)
	}
	if entry, ok := a.viewCache[key]; ok {
		return &viewFlight{done: closedSignal(), response: cloneCapture(entry.response)}, false
	}
	if flight := a.viewFlights[key]; flight != nil {
		return flight, false
	}
	flight := &viewFlight{done: make(chan struct{})}
	a.viewFlights[key] = flight
	return flight, true
}

func closedSignal() chan struct{} {
	done := make(chan struct{})
	close(done)
	return done
}

func (a *app) finishViewFlight(key string, flight *viewFlight, response *capture) {
	a.viewMu.Lock()
	flight.response = nil
	if response != nil {
		flight.response = cloneCapture(response)
		entryBytes := response.body.Len() + len(key)
		for k, values := range response.h {
			entryBytes += len(k)
			for _, value := range values {
				entryBytes += len(value)
			}
		}
		if entryBytes <= maxViewCacheBytes {
			if a.viewCache == nil {
				a.viewCache = make(map[string]cachedView)
			}
			if _, exists := a.viewCache[key]; !exists {
				for a.viewCacheBytes+entryBytes > maxViewCacheBytes && len(a.viewCacheOrder) > 0 {
					oldest := a.viewCacheOrder[0]
					a.viewCacheOrder = a.viewCacheOrder[1:]
					if old, ok := a.viewCache[oldest]; ok {
						a.viewCacheBytes -= old.bytes
						delete(a.viewCache, oldest)
					}
				}
				a.viewCache[key] = cachedView{response: cloneCapture(response), bytes: entryBytes}
				a.viewCacheOrder = append(a.viewCacheOrder, key)
				a.viewCacheBytes += entryBytes
			}
		}
	}
	delete(a.viewFlights, key)
	close(flight.done)
	a.viewMu.Unlock()
}

func writeCapture(w http.ResponseWriter, cw *capture) {
	for k, v := range cw.h {
		for _, x := range v {
			w.Header().Add(k, x)
		}
	}
	status := cw.status
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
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
	if r.Method == http.MethodGet && r.URL.Path == "/dashboard" {
		serveDashboard(w)
		return
	}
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
	momentBefore := a.s.MomentSequence
	var idemID, fp string
	if r.Method == "POST" {
		k := r.Header.Get("Idempotency-Key")
		if utf8.RuneCountInString(k) < 1 || utf8.RuneCountInString(k) > 200 {
			fail(w, 422, "validation_failed")
			return
		}
		if !validPayload(typ, body) {
			fail(w, 422, "validation_failed")
			return
		}
		canonical, canonicalErr := canonicalJSON(body)
		if canonicalErr != nil {
			fail(w, 422, "validation_failed")
			return
		}
		fp = fingerprint(r.Method, r.URL.Path, canonical)
		idemID = callerKey(c) + "\x00" + k
		if previous, found := a.s.Idempotency[idemID]; found {
			if previous.Fingerprint != fp {
				fail(w, 409, "idempotency_key_reuse")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(previous.Status)
			_, _ = w.Write(previous.Body)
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
	case "amendment":
		a.amend(w, body, ids[0])
	case "withdrawal":
		a.withdraw(w, body, ids[0])
	case "acceptance":
		a.accept(w, body, c)
	case "scan":
		a.scan(w, body, ids[0])
	case "change":
		a.change(w, body, ids[0])
	case "plan":
		a.plan(w, body)
	case "yank":
		a.yank(w, body)
	case "freeze":
		a.freeze(w, body, c)
	case "token":
		a.token(w, body)
	case "getadvisory":
		a.getAdvisory(w, ids[0])
	case "getdeployment":
		a.getDeployment(w, r, ids[0])
	case "exposures":
		a.getExposures(w, r, c)
	case "summary":
		a.summary(w, r)
	default:
		fail(w, 404, "not_found")
	}
	if r.Method == http.MethodPost {
		if !a.recoveringWAL {
			a.extendExposurePairDayIndex()
		}
		if !a.recoveringWAL {
			if response, ok := w.(*capture); ok && response.status >= 200 && response.status < 300 {
				if day, changesExposureView := minAsOfDayForWrite(typ, body); changesExposureView {
					a.invalidateAsOfMemoFrom(day)
					a.scheduleAsOfPrewarm()
				}
			}
		}
	}
	if idemID != "" {
		if c, ok := w.(*capture); ok {
			status := c.status
			if status == 0 {
				status = 200
			}
			a.recordKnownRequest(body, momentBefore, status)
		}
	}
	if idemID != "" {
		if c, ok := w.(*capture); ok {
			status := c.status
			if status == 0 {
				status = 200
			}
			a.s.Idempotency[idemID] = idemRecord{Fingerprint: fp, Status: status, Body: append([]byte{}, c.body.Bytes()...)}
		}
	}
}

func (a *app) recordKnownRequest(body []byte, before uint64, status int) {
	if status < 200 || status >= 300 {
		return
	}
	var v struct {
		Day *int `json:"day"`
	}
	if json.Unmarshal(body, &v) != nil || v.Day == nil {
		return
	}
	if a.s.MomentSequence == before {
		a.nextMoment()
	}
	a.s.KnownEvents = append(a.s.KnownEvents, knownEvent{Day: *v.Day, Sequence: a.s.MomentSequence})
}

func callerKey(c caller) string {
	if c.Role == "team" {
		return "team:" + c.TeamID
	}
	return "role:" + c.Role
}
func validPayload(typ string, b []byte) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(b, &fields) != nil || fields == nil {
		return false
	}
	required := func(names ...string) bool {
		for _, n := range names {
			v, ok := fields[n]
			if !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
				return false
			}
		}
		return true
	}
	switch typ {
	case "release":
		var x releaseBody
		if !optionalEcosystemValid(fields) || !required("package", "version", "day") || decode(b, &x) != nil || !validPkg(x.Package) || !version.ValidEcosystem(version.Ecosystem(ecosystemField(x.Ecosystem))) || !validVersionFor(ecosystemField(x.Ecosystem), x.Version) || x.Day < 0 {
			return false
		}
		_, ok := parseReleaseRequires(b, ecosystemField(x.Ecosystem), x.Package)
		return ok
	case "yank":
		var x releaseBody
		return optionalEcosystemValid(fields) && required("package", "version", "day") && decode(b, &x) == nil && validPkg(x.Package) && version.ValidEcosystem(version.Ecosystem(ecosystemField(x.Ecosystem))) && validVersionFor(ecosystemField(x.Ecosystem), x.Version) && x.Day >= 0
	case "freeze":
		var x freezeBody
		return required("deployment_id", "from", "until", "day") && decode(b, &x) == nil && validID(x.DeploymentID) && x.Day >= 0 && x.From >= x.Day && x.Until >= x.From
	case "advisory":
		var x advisoryBody
		if !optionalEcosystemValid(fields) || !required("advisory_id", "package", "ranges", "severity", "likelihood", "day") || decode(b, &x) != nil || !validID(x.ID) || !validPkg(x.Package) || !version.ValidEcosystem(version.Ecosystem(ecosystemField(x.Ecosystem))) || len(x.Ranges) < 1 || len(x.Ranges) > 10 || x.Severity < 0 || x.Severity > 100 || x.Likelihood < 0 || x.Likelihood > 1000 || x.Day < 0 {
			return false
		}
		if !rangeObjectsValid(b) {
			return false
		}
		for _, rg := range x.Ranges {
			for _, s := range []*string{rg.Introduced, rg.Fixed} {
				if s != nil {
					if !validVersionFor(ecosystemField(x.Ecosystem), *s) {
						return false
					}
				}
			}
			if rg.Introduced != nil && rg.Fixed != nil {
				cmp, _ := version.Compare(version.Ecosystem(ecosystemField(x.Ecosystem)), *rg.Introduced, *rg.Fixed)
				if cmp >= 0 {
					return false
				}
			}
		}
		return true
	case "exploit":
		var x exploitBody
		return required("day") && !fieldNull(fields, "since") && decode(b, &x) == nil && x.Day >= 0 && (x.Since == nil || *x.Since >= 0 && *x.Since <= x.Day)
	case "amendment":
		var x amendmentBody
		if !required("day") || fieldNull(fields, "ranges") || fieldNull(fields, "severity") || decode(b, &x) != nil || x.Day < 0 || x.Ranges == nil && x.Severity == nil || x.Severity != nil && (*x.Severity < 0 || *x.Severity > 100) {
			return false
		}
		if x.Ranges != nil && (len(x.Ranges) < 1 || len(x.Ranges) > 10 || !rangeObjectsValidFor(b, "ranges")) {
			return false
		}
		return true
	case "withdrawal":
		var x dayBody
		return required("day") && decode(b, &x) == nil && x.Day >= 0
	case "acceptance":
		var x acceptanceBody
		return required("deployment_id", "advisory_id", "until", "day") && decode(b, &x) == nil && validID(x.DeploymentID) && validID(x.AdvisoryID) && x.Day >= 0 && x.Until >= x.Day
	case "scan":
		var x scanBody
		if !required("day", "packages") || !packageEcosystemsValid(fields["packages"]) || decode(b, &x) != nil || x.Day < 0 || x.Packages == nil {
			return false
		}
		seen := map[string]bool{}
		for _, p := range x.Packages {
			e := ecosystemField(p.Ecosystem)
			if !validPkg(p.Package) || !version.ValidEcosystem(version.Ecosystem(e)) || !validVersionFor(e, p.Version) || seen[packageKey(e, p.Package)] {
				return false
			}
			seen[packageKey(e, p.Package)] = true
		}
		return true
	case "change":
		var x changeBody
		if !required("day") || decode(b, &x) != nil || x.Day < 0 || x.Criticality == nil && x.Windows == nil {
			return false
		}
		if fieldNull(fields, "criticality") || fieldNull(fields, "windows") {
			return false
		}
		if x.Criticality != nil && (*x.Criticality < 1 || *x.Criticality > 5) {
			return false
		}
		return x.Windows == nil || validWindows(*x.Windows)
	case "plan":
		var x struct {
			Day   int `json:"day"`
			Slots int `json:"slots"`
		}
		return required("day", "slots") && decode(b, &x) == nil && x.Day >= 0 && x.Slots >= 0 && x.Slots <= 1000
	case "token":
		var x tokenBody
		if !required("token", "day") || decode(b, &x) != nil || x.Token == "" || x.Day < 0 || hasField(fields, "feed") || hasField(fields, "scanner") || fieldNull(fields, "team_id") || fieldNull(fields, "role") {
			return false
		}
		n := 0
		if x.TeamID != nil {
			n++
			if !validID(*x.TeamID) {
				return false
			}
		}
		if x.Role != nil {
			n++
			if *x.Role != "feed" && *x.Role != "scanner" {
				return false
			}
		}
		return n == 1
	}
	return false
}
func fieldNull(m map[string]json.RawMessage, k string) bool {
	v, ok := m[k]
	return ok && bytes.Equal(bytes.TrimSpace(v), []byte("null"))
}
func hasField(m map[string]json.RawMessage, k string) bool { _, ok := m[k]; return ok }
func packageEcosystemsValid(raw json.RawMessage) bool {
	var rows []json.RawMessage
	if json.Unmarshal(raw, &rows) != nil {
		return false
	}
	for _, row := range rows {
		var fields map[string]json.RawMessage
		if json.Unmarshal(row, &fields) != nil || fields == nil || !optionalEcosystemValid(fields) {
			return false
		}
	}
	return true
}
func rangeObjectsValid(body []byte) bool {
	return rangeObjectsValidFor(body, "ranges")
}
func rangeObjectsValidFor(body []byte, field string) bool {
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil {
		return false
	}
	var ranges []json.RawMessage
	if json.Unmarshal(top[field], &ranges) != nil {
		return false
	}
	for _, raw := range ranges {
		var item map[string]json.RawMessage
		if json.Unmarshal(raw, &item) != nil || len(item) != 2 {
			return false
		}
		if _, ok := item["introduced"]; !ok {
			return false
		}
		if _, ok := item["fixed"]; !ok {
			return false
		}
	}
	return true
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
	if method == "POST" && path == "/acceptances" {
		return "acceptance", nil, allow("team", "ops"), true
	}
	if method == "POST" && path == "/tokens" {
		return "token", nil, allow("ops"), true
	}
	if method == "POST" && path == "/plans" {
		return "plan", nil, allow("ops"), true
	}
	if method == "POST" && path == "/yanks" {
		return "yank", nil, allow("feed"), true
	}
	if method == "POST" && path == "/freezes" {
		return "freeze", nil, allow("ops", "team"), true
	}
	if method == "GET" && path == "/summary" {
		return "summary", nil, allow("ops"), true
	}
	if method == "GET" && path == "/exposures" {
		return "exposures", nil, allow("ops", "team"), true
	}
	p := strings.Split(strings.Trim(path, "/"), "/")
	if len(p) == 3 && p[0] == "advisories" && p[2] == "amendments" && method == "POST" {
		return "amendment", []string{p[1]}, allow("feed"), true
	}
	if len(p) == 3 && p[0] == "advisories" && p[2] == "withdrawal" && method == "POST" {
		return "withdrawal", []string{p[1]}, allow("feed"), true
	}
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
	if typ == "getadvisory" || typ == "exploit" || typ == "amendment" || typ == "withdrawal" {
		_, ok := a.s.Advisories[ids[0]]
		return ok
	}
	return true
}
func readBody(r *http.Request) ([]byte, error) {
	if r.Method != "POST" {
		return nil, nil
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, 32<<20))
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
func hasRequiredTopFields(b []byte, names ...string) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(b, &fields) != nil || fields == nil {
		return false
	}
	for _, name := range names {
		value, ok := fields[name]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return false
		}
	}
	return true
}

func (a *app) testRoute(w http.ResponseWriter, r *http.Request) {
	switch r.Method + " " + r.URL.Path {
	case "POST /_test/reset":
		a.reset(w, r)
	case "GET /_test/export":
		writeJSON(w, 200, a.exportState())
	case "POST /_test/import":
		a.importState(w, r)
	default:
		fail(w, 404, "not_found")
	}
}

func (a *app) exportState() storedState {
	s := a.s
	s.SchemaVersion = 4
	s.ExposureHistory = a.exposureHistoryRows()
	// Keep the per-pair timeline order produced by replay. Closed day and version
	// are not a total chronology: multiple transitions can happen on the same
	// day, and sorting those rows changes as_of/known results after re-import.
	sort.SliceStable(s.ExposureHistory, func(i, j int) bool {
		left, right := s.ExposureHistory[i], s.ExposureHistory[j]
		if left.DeploymentID != right.DeploymentID {
			return left.DeploymentID < right.DeploymentID
		}
		return left.AdvisoryID < right.AdvisoryID
	})
	return s
}

func (a *app) exposureHistoryRows() []exposure {
	if a.exposureHistoryByPair == nil {
		return append([]exposure(nil), a.s.ExposureHistory...)
	}
	capacity := 0
	for _, pairRows := range a.exposureHistoryByPair {
		capacity += len(pairRows)
	}
	rows := make([]exposure, 0, capacity)
	for _, pairRows := range a.exposureHistoryByPair {
		rows = append(rows, pairRows...)
	}
	return rows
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
	if e != nil || !hasRequiredTopFields(b, "teams", "deployments", "feed_token", "scanner_token", "ops_token") || decode(b, &x) != nil {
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
		n.InitialDeployments[d.ID] = deploymentSnapshot{Criticality: d.Criticality, Windows: append([]int{}, d.Windows...)}
	}
	a.knownEpoch++
	a.s = n
	a.rebuildHistoryIndexes()
	a.invalidateSummaryCache()
	a.clearAsOfMemo()
	a.scheduleAsOfPrewarm()
	w.WriteHeader(204)
}
func (a *app) importState(w http.ResponseWriter, r *http.Request) {
	b, err := readBody(r)
	var next storedState
	if err != nil || !hasRequiredTopFields(b, "teams", "tokens", "ever_tokens", "deployments", "releases", "advisories", "exposures", "exposure_history", "scans", "changes", "highest_day", "plans", "idempotency") || decode(b, &next) != nil {
		fail(w, 422, "validation_failed")
		return
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(b, &fields)
	stage3Export := next.SchemaVersion == 3 || next.SchemaVersion == 4
	if _, hasStage3Releases := fields["release_records"]; hasStage3Releases {
		stage3Export = true // compatibility with stage-3 exports made before the marker
	}
	if stage3Export {
		next.Highest = highestDatedDay(&next)
	}
	if !validState(&next) {
		fail(w, 422, "validation_failed")
		return
	}
	if !stage3Export {
		// Stage-1/2 formats have no retained as_of history, so the imported snapshot day
		// is the earliest queryable point. Stage-3 exports preserve their existing floor.
		next.AsOfFloor = next.Highest
	} else if next.SchemaVersion == 0 {
		next.SchemaVersion = 3
	}
	if next.SchemaVersion == 3 {
		next.ScanFloor = highestDatedDay(&next)
	}
	if next.SchemaVersion == 3 {
		next.SchemaVersion = 4
	}
	a.knownEpoch++
	a.s = next
	a.rebuildHistoryIndexes()
	a.invalidateSummaryCache()
	a.clearAsOfMemo()
	a.scheduleAsOfPrewarm()
	w.WriteHeader(204)
}

func highestDatedDay(s *storedState) int {
	highest := s.Highest
	consider := func(day int) {
		if day > highest {
			highest = day
		}
	}
	for _, versions := range s.Releases {
		for _, day := range versions {
			consider(day)
		}
	}
	for _, record := range s.ReleaseRecords {
		consider(record.Day)
	}
	for _, advisory := range s.Advisories {
		if advisory == nil {
			continue
		}
		consider(advisory.Day)
		if advisory.Exploited != nil {
			consider(*advisory.Exploited)
		}
		if advisory.AmendedDay != nil {
			consider(*advisory.AmendedDay)
		}
		if advisory.WithdrawnDay != nil {
			consider(*advisory.WithdrawnDay)
		}
		for _, amendment := range advisory.Amendments {
			consider(amendment.Day)
		}
	}
	for _, scan := range s.Scans {
		consider(scan.Day)
	}
	for _, deployment := range s.Deployments {
		if deployment != nil && deployment.LastScan != nil {
			consider(*deployment.LastScan)
		}
	}
	for _, record := range s.ExposureHistory {
		consider(record.OpenedDay)
		if record.ClosedDay != nil {
			consider(*record.ClosedDay)
		}
	}
	for _, record := range s.Exposures {
		consider(record.OpenedDay)
		if record.ClosedDay != nil {
			consider(*record.ClosedDay)
		}
	}
	for _, change := range s.Changes {
		consider(change.Day)
	}
	for _, acceptance := range s.Acceptances {
		consider(acceptance.From)
	}
	for day := range s.Plans {
		if parsed, err := strconv.Atoi(day); err == nil {
			consider(parsed)
		}
	}
	for _, freeze := range s.Freezes {
		consider(freeze.Day)
	}
	for _, event := range s.KnownEvents {
		consider(event.Day)
	}
	return highest
}

func normalizeStateEcosystems(s *storedState) bool {
	if s.Acceptances == nil {
		s.Acceptances = []acceptanceRecord{}
	}
	if s.KnownEvents == nil {
		s.KnownEvents = []knownEvent{}
	}
	if s.InitialDeployments == nil {
		s.InitialDeployments = map[string]deploymentSnapshot{}
		for id, d := range s.Deployments {
			if d != nil {
				s.InitialDeployments[id] = deploymentSnapshot{Criticality: d.Criticality, Windows: append([]int{}, d.Windows...)}
			}
		}
	}
	if s.ReleaseRecords == nil {
		// Stage-1/2 exports have only the release index. Their releases require nothing.
		s.ReleaseRecords = []releaseRecord{}
		for pkg, vs := range s.Releases {
			for text, day := range vs {
				s.ReleaseRecords = append(s.ReleaseRecords, releaseRecord{PackageKey: pkg, Version: text, Day: day, Requires: []requirementBody{}})
			}
		}
	}
	if s.Yanks == nil {
		s.Yanks = map[string]bool{}
	}
	if s.Freezes == nil {
		s.Freezes = []freezeRecord{}
	}
	convert := func(src map[string]string) (map[string]string, bool) {
		if src == nil {
			return map[string]string{}, true
		}
		canonical := true
		for k := range src {
			eco, name, ok := splitPackageKey(k)
			if !ok {
				return nil, false
			}
			nk := packageKey(eco, name)
			canonical = canonical && nk == k
		}
		if canonical {
			return src, true
		}
		dst := make(map[string]string, len(src))
		for k, v := range src {
			eco, name, _ := splitPackageKey(k)
			nk := packageKey(eco, name)
			if _, exists := dst[nk]; exists {
				return nil, false
			}
			dst[nk] = v
		}
		return dst, true
	}
	for _, d := range s.Deployments {
		if d == nil {
			return false
		}
		m, ok := convert(d.Packages)
		if !ok {
			return false
		}
		d.Packages = m
	}
	for i := range s.Scans {
		m, ok := convert(s.Scans[i].Packages)
		if !ok {
			return false
		}
		s.Scans[i].Packages = m
	}
	rels := map[string]map[string]int{}
	for k, vs := range s.Releases {
		eco, name, ok := splitPackageKey(k)
		if !ok {
			return false
		}
		nk := packageKey(eco, name)
		if rels[nk] != nil {
			return false
		}
		rels[nk] = vs
	}
	s.Releases = rels
	for _, a := range s.Advisories {
		if a == nil {
			return false
		}
		a.Ecosystem = ecosystemField(a.Ecosystem)
	}
	for k, e := range s.Exposures {
		e.Ecosystem = ecosystemField(e.Ecosystem)
		s.Exposures[k] = e
	}
	for i := range s.ExposureHistory {
		s.ExposureHistory[i].Ecosystem = ecosystemField(s.ExposureHistory[i].Ecosystem)
	}
	for k, v := range s.Yanks {
		parts := strings.SplitN(k, "\x00", 2)
		if len(parts) != 2 {
			return false
		}
		eco, name, ok := splitPackageKey(parts[0])
		if !ok || !has(s.Releases[packageKey(eco, name)], parts[1]) || !v {
			return false
		}
	}
	for _, f := range s.Freezes {
		if !validID(f.DeploymentID) || s.Deployments[f.DeploymentID] == nil || f.Day < 0 || f.Day > s.Highest || f.From < f.Day || f.Until < f.From {
			return false
		}
	}
	return true
}
func releasedEquivalent(s *storedState, pkg, text string) bool {
	eco, _, ok := splitPackageKey(pkg)
	if !ok {
		return false
	}
	for v := range s.Releases[pkg] {
		if c, err := version.Compare(version.Ecosystem(eco), v, text); err == nil && c == 0 {
			return true
		}
	}
	return false
}

func validState(s *storedState) bool {
	if !normalizeStateEcosystems(s) {
		return false
	}
	if s.SchemaVersion != 0 && s.SchemaVersion != 3 && s.SchemaVersion != 4 || s.Teams == nil || s.Tokens == nil || s.Ever == nil || s.Deployments == nil || s.Releases == nil || s.Advisories == nil || s.Exposures == nil || s.ExposureHistory == nil || s.Scans == nil || s.Changes == nil || s.Plans == nil || s.Idempotency == nil || s.Acceptances == nil || s.KnownEvents == nil || s.Highest < 0 {
		return false
	}
	for _, held := range s.Ever {
		if !held {
			return false
		}
	}
	for id, tok := range s.Teams {
		if !validID(id) || tok == "" || !s.Ever[tok] {
			return false
		}
		c, ok := s.Tokens[tok]
		if !ok || c.Role != "team" || c.TeamID != id {
			return false
		}
	}
	for tok, c := range s.Tokens {
		if tok == "" || !s.Ever[tok] {
			return false
		}
		if c.Role == "team" {
			if s.Teams[c.TeamID] != tok {
				return false
			}
		} else if c.Role != "feed" && c.Role != "scanner" && c.Role != "ops" {
			return false
		}
	}
	type validatedReleaseVersions struct {
		ecosystem string
		versions  []string
	}
	releaseVersions := make(map[string]validatedReleaseVersions, len(s.Releases))
	for pkg, versions := range s.Releases {
		eco, _, ok := splitPackageKey(pkg)
		if !ok || versions == nil {
			return false
		}
		texts := make([]string, 0, len(versions))
		for v, d := range versions {
			if !validVersionFor(eco, v) || d < 0 || d > s.Highest {
				return false
			}
			texts = append(texts, v)
		}
		sort.Slice(texts, func(i, j int) bool { c, _ := version.Compare(version.Ecosystem(eco), texts[i], texts[j]); return c < 0 })
		for i := 1; i < len(texts); i++ {
			c, _ := version.Compare(version.Ecosystem(eco), texts[i-1], texts[i])
			if c == 0 {
				return false
			}
		}
		releaseVersions[pkg] = validatedReleaseVersions{ecosystem: eco, versions: texts}
	}
	isReleasedEquivalent := func(pkg, text string) bool {
		known, ok := releaseVersions[pkg]
		if !ok {
			return false
		}
		index := sort.Search(len(known.versions), func(i int) bool {
			cmp, err := version.Compare(version.Ecosystem(known.ecosystem), known.versions[i], text)
			return err != nil || cmp >= 0
		})
		if index == len(known.versions) {
			return false
		}
		cmp, err := version.Compare(version.Ecosystem(known.ecosystem), known.versions[index], text)
		return err == nil && cmp == 0
	}
	for id, d := range s.Deployments {
		if d == nil || id != d.ID || !validID(id) || s.Teams[d.TeamID] == "" || d.Criticality < 1 || d.Criticality > 5 || !validWindows(d.Windows) || d.Packages == nil {
			return false
		}
		if d.LastScan != nil && (*d.LastScan < 0 || *d.LastScan > s.Highest) {
			return false
		}
		for p, v := range d.Packages {
			eco, name, ok := splitPackageKey(p)
			if !ok || !validVersionFor(eco, v) || !isReleasedEquivalent(packageKey(eco, name), v) {
				return false
			}
		}
	}
	for id, adv := range s.Advisories {
		if len(adv.InitialRanges) == 0 {
			adv.InitialRanges = append([]rangeJSON(nil), adv.RangeJSON...)
			adv.InitialSeverity = adv.Severity
		}
		if adv == nil || id != adv.ID || !validID(id) || !validPkg(adv.Package) || !version.ValidEcosystem(version.Ecosystem(ecosystemField(adv.Ecosystem))) || adv.Severity < 0 || adv.Severity > 100 || adv.Likelihood < 0 || adv.Likelihood > 1000 || adv.Day < 0 || adv.Day > s.Highest || len(adv.RangeJSON) < 1 || len(adv.RangeJSON) > 10 {
			return false
		}
		for _, r := range adv.RangeJSON {
			for _, v := range []*string{r.Introduced, r.Fixed} {
				if v != nil && !validVersionFor(ecosystemField(adv.Ecosystem), *v) {
					return false
				}
			}
			if r.Introduced != nil && r.Fixed != nil {
				c, _ := version.Compare(version.Ecosystem(ecosystemField(adv.Ecosystem)), *r.Introduced, *r.Fixed)
				if c >= 0 {
					return false
				}
			}
		}
		if adv.Exploited != nil && (*adv.Exploited < adv.Day || *adv.Exploited > s.Highest) {
			return false
		}
	}
	for key, e := range s.Exposures {
		d := s.Deployments[e.DeploymentID]
		adv := s.Advisories[e.AdvisoryID]
		if key != e.DeploymentID+"/"+e.AdvisoryID || d == nil || adv == nil || e.ClosedDay != nil || e.Package != adv.Package || ecosystemField(e.Ecosystem) != ecosystemField(adv.Ecosystem) || e.OpenedDay < 0 || e.OpenedDay > s.Highest || !isReleasedEquivalent(packageKey(ecosystemField(e.Ecosystem), e.Package), e.Version) {
			return false
		}
		delay := 30
		if adv.Severity >= 90 {
			delay = 7
		} else if adv.Severity < 40 {
			delay = 180
		} else if adv.Severity < 70 {
			delay = 90
		}
		if e.FixBy != e.OpenedDay+delay {
			return false
		}
		cur := d.Packages[packageKey(ecosystemField(adv.Ecosystem), adv.Package)]
		if cur == "" || !containsVersion(adv, cur) {
			return false
		}
	}
	openHistory := map[string]bool{}
	for _, e := range s.ExposureHistory {
		d := s.Deployments[e.DeploymentID]
		adv := s.Advisories[e.AdvisoryID]
		if d == nil || adv == nil || e.Package != adv.Package || ecosystemField(e.Ecosystem) != ecosystemField(adv.Ecosystem) || e.OpenedDay < 0 || e.OpenedDay > s.Highest || !isReleasedEquivalent(packageKey(ecosystemField(e.Ecosystem), e.Package), e.Version) {
			return false
		}
		delay := e.FixBy - e.OpenedDay
		if s.SchemaVersion < 4 {
			delay = severityDelay(adv.Severity)
			if e.FixBy != e.OpenedDay+delay {
				return false
			}
		} else if delay != 7 && delay != 30 && delay != 90 && delay != 180 {
			return false
		}
		if e.ClosedDay != nil {
			if *e.ClosedDay < e.OpenedDay || *e.ClosedDay > s.Highest {
				return false
			}
		} else {
			key := e.DeploymentID + "/" + e.AdvisoryID
			if openHistory[key] {
				return false
			}
			openHistory[key] = true
			cur, ok := s.Exposures[key]
			if !ok || cur.OpenedDay != e.OpenedDay || (s.SchemaVersion < 4 && cur.FixBy != e.FixBy) || cur.Version != e.Version {
				return false
			}
		}
	}
	if len(openHistory) != len(s.Exposures) {
		return false
	}
	for _, scan := range s.Scans {
		if s.Deployments[scan.DeploymentID] == nil || scan.Day < 0 || scan.Day > s.Highest || scan.Packages == nil {
			return false
		}
		for p, v := range scan.Packages {
			eco, name, ok := splitPackageKey(p)
			if !ok || !validVersionFor(eco, v) || !isReleasedEquivalent(packageKey(eco, name), v) {
				return false
			}
		}
	}
	for _, change := range s.Changes {
		if s.Deployments[change.DeploymentID] == nil || change.Day < 0 || change.Day > s.Highest || change.Criticality == nil && change.Windows == nil {
			return false
		}
		if change.Criticality != nil && (*change.Criticality < 1 || *change.Criticality > 5) {
			return false
		}
		if change.Windows != nil && !validWindows(*change.Windows) {
			return false
		}
	}
	for day, p := range s.Plans {
		n, err := strconv.Atoi(day)
		if err != nil || n < 0 || n > s.Highest || len(p) == 0 || !json.Valid(p) {
			return false
		}
		var planDoc struct {
			Plan *struct {
				Day      *int `json:"day"`
				Slots    *int `json:"slots"`
				Upgrades []struct {
					DeploymentID string `json:"deployment_id"`
					Ecosystem    string `json:"ecosystem"`
					Package      string `json:"package"`
					Version      string `json:"version"`
				} `json:"upgrades"`
			} `json:"plan"`
		}
		if decode(p, &planDoc) != nil || planDoc.Plan == nil || planDoc.Plan.Day == nil || planDoc.Plan.Slots == nil || planDoc.Plan.Upgrades == nil || *planDoc.Plan.Day != n || *planDoc.Plan.Slots < 0 || *planDoc.Plan.Slots > 1000 {
			return false
		}
		seen := map[string]bool{}
		sharedSlots := map[string]bool{}
		usedSlots := 0
		for _, u := range planDoc.Plan.Upgrades {
			eco := ecosystemField(u.Ecosystem)
			pk := packageKey(eco, u.Package)
			if s.Deployments[u.DeploymentID] == nil || !validPkg(u.Package) || !version.ValidEcosystem(version.Ecosystem(eco)) || !validVersionFor(eco, u.Version) || !isReleasedEquivalent(pk, u.Version) || s.Releases[pk][u.Version] > n || seen[u.DeploymentID+"/"+pk] {
				return false
			}
			seen[u.DeploymentID+"/"+pk] = true
			if eco == "plain" {
				usedSlots++
			} else {
				sk := pk + "\x00" + u.Version
				if !sharedSlots[sk] {
					sharedSlots[sk] = true
					usedSlots++
				}
			}
		}
		if usedSlots > *planDoc.Plan.Slots {
			return false
		}
	}
	for key, v := range s.Idempotency {
		if key == "" || len(v.Fingerprint) != 64 || v.Status < 100 || v.Status > 599 || len(v.Body) == 0 || !json.Valid(v.Body) {
			return false
		}
	}
	return true
}

type releaseBody struct {
	Ecosystem string            `json:"ecosystem"`
	Package   string            `json:"package"`
	Version   string            `json:"version"`
	Day       int               `json:"day"`
	Requires  []requirementBody `json:"requires"`
}

func parseReleaseRequires(body []byte, ecosystem, ownPackage string) ([]requirementBody, bool) {
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil {
		return nil, false
	}
	raw, exists := top["requires"]
	if !exists {
		return []requirementBody{}, true
	}
	var rows []json.RawMessage
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, &rows) != nil || len(rows) > 10 {
		return nil, false
	}
	seen := map[string]bool{}
	out := make([]requirementBody, 0, len(rows))
	for _, row := range rows {
		var fields map[string]json.RawMessage
		if json.Unmarshal(row, &fields) != nil || fields == nil || len(fields) != 2 {
			return nil, false
		}
		var req requirementBody
		if json.Unmarshal(row, &req) != nil || !validPkg(req.Package) || req.Package == ownPackage || seen[req.Package] {
			return nil, false
		}
		rangeRaw, ok := fields["range"]
		if !ok {
			return nil, false
		}
		var rangeFields map[string]json.RawMessage
		if json.Unmarshal(rangeRaw, &rangeFields) != nil || rangeFields == nil || len(rangeFields) != 2 {
			return nil, false
		}
		if _, ok := rangeFields["introduced"]; !ok {
			return nil, false
		}
		if _, ok := rangeFields["fixed"]; !ok {
			return nil, false
		}
		for _, v := range []*string{req.Range.Introduced, req.Range.Fixed} {
			if v != nil && !validVersionFor(ecosystem, *v) {
				return nil, false
			}
		}
		if req.Range.Introduced != nil && req.Range.Fixed != nil {
			cmp, _ := version.Compare(version.Ecosystem(ecosystem), *req.Range.Introduced, *req.Range.Fixed)
			if cmp >= 0 {
				return nil, false
			}
		}
		seen[req.Package] = true
		out = append(out, req)
	}
	return out, true
}

type freezeBody struct {
	DeploymentID string `json:"deployment_id"`
	From         int    `json:"from"`
	Until        int    `json:"until"`
	Day          int    `json:"day"`
}

func (a *app) yank(w http.ResponseWriter, b []byte) {
	var x releaseBody
	if decode(b, &x) != nil {
		fail(w, 422, "validation_failed")
		return
	}
	e := ecosystemField(x.Ecosystem)
	pkg := packageKey(e, x.Package)
	if x.Day < a.s.Highest {
		fail(w, 409, "stale_time")
		return
	}
	var released string
	for text := range a.s.Releases[pkg] {
		if c, _ := version.Compare(version.Ecosystem(e), text, x.Version); c == 0 {
			released = text
			break
		}
	}
	if released == "" {
		fail(w, 409, "unknown_release")
		return
	}
	key := yankedKey(pkg, released)
	if a.s.Yanks[key] {
		fail(w, 409, "already_yanked")
		return
	}
	a.s.Yanks[key] = true
	a.s.Highest = x.Day
	writeJSON(w, 200, map[string]any{"yank": map[string]any{"ecosystem": e, "package": x.Package, "version": released, "day": x.Day}})
}

func (a *app) freeze(w http.ResponseWriter, b []byte, c caller) {
	var x freezeBody
	if decode(b, &x) != nil {
		fail(w, 422, "validation_failed")
		return
	}
	if x.Day < a.s.Highest {
		fail(w, 409, "stale_time")
		return
	}
	d := a.s.Deployments[x.DeploymentID]
	if d == nil || (c.Role == "team" && d.TeamID != c.TeamID) {
		fail(w, 404, "not_found")
		return
	}
	f := freezeRecord{DeploymentID: x.DeploymentID, From: x.From, Until: x.Until, Day: x.Day}
	a.s.Freezes = append(a.s.Freezes, f)
	a.s.Highest = x.Day
	writeJSON(w, 201, map[string]any{"freeze": f})
}

func (a *app) release(w http.ResponseWriter, r *http.Request, b []byte) {
	var x releaseBody
	if decode(b, &x) != nil {
		fail(w, 422, "validation_failed")
		return
	}
	e := ecosystemField(x.Ecosystem)
	if !validPkg(x.Package) || !version.ValidEcosystem(version.Ecosystem(e)) || !validVersionFor(e, x.Version) || x.Day < 0 {
		fail(w, 422, "validation_failed")
		return
	}
	requires, valid := parseReleaseRequires(b, e, x.Package)
	if !valid {
		fail(w, 422, "validation_failed")
		return
	}
	if x.Day < a.s.Highest {
		fail(w, 409, "stale_time")
		return
	}
	pkg := packageKey(e, x.Package)
	for text := range a.s.Releases[pkg] {
		if cmp, _ := version.Compare(version.Ecosystem(e), text, x.Version); cmp == 0 {
			fail(w, 409, "already_released")
			return
		}
	}
	if a.s.Releases[pkg] == nil {
		a.s.Releases[pkg] = map[string]int{}
	}
	a.s.Releases[pkg][x.Version] = x.Day
	a.s.ReleaseRecords = append(a.s.ReleaseRecords, releaseRecord{PackageKey: pkg, Version: x.Version, Day: x.Day, Requires: requires})
	a.s.Highest = x.Day
	writeJSON(w, 201, map[string]any{"release": map[string]any{"ecosystem": e, "package": x.Package, "version": x.Version, "day": x.Day, "requires": requires}})
}
func clonePackages(src map[string]string) map[string]string {
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}
func has(m map[string]int, k string) bool { _, ok := m[k]; return ok }
func validVersion(s string) bool          { return validVersionFor("plain", s) }
func validVersionFor(e, s string) bool    { return version.Validate(version.Ecosystem(e), s) == nil }
func containsVersion(a *advisory, text string) bool {
	return containsVersionRanges(a, a.RangeJSON, text)
}
func containsVersionRanges(a *advisory, ranges []rangeJSON, text string) bool {
	e := version.Ecosystem(ecosystemField(a.Ecosystem))
	for _, r := range ranges {
		loOK, hiOK := true, true
		if r.Introduced != nil {
			c, err := version.Compare(e, text, *r.Introduced)
			loOK = err == nil && c >= 0
		}
		if r.Fixed != nil {
			c, err := version.Compare(e, text, *r.Fixed)
			hiOK = err == nil && c < 0
		}
		if loOK && hiOK {
			return true
		}
	}
	return false
}

type advisoryBody struct {
	ID         string      `json:"advisory_id"`
	Ecosystem  string      `json:"ecosystem"`
	Package    string      `json:"package"`
	Ranges     []rangeJSON `json:"ranges"`
	Severity   int         `json:"severity"`
	Likelihood int         `json:"likelihood"`
	Day        int         `json:"day"`
}

func (a *app) createAdvisory(w http.ResponseWriter, b []byte) {
	var x advisoryBody
	if decode(b, &x) != nil || !validID(x.ID) || !validPkg(x.Package) || !version.ValidEcosystem(version.Ecosystem(ecosystemField(x.Ecosystem))) || len(x.Ranges) < 1 || len(x.Ranges) > 10 || x.Severity < 0 || x.Severity > 100 || x.Likelihood < 0 || x.Likelihood > 1000 || x.Day < 0 {
		fail(w, 422, "validation_failed")
		return
	}
	for _, rg := range x.Ranges {
		for _, v := range []*string{rg.Introduced, rg.Fixed} {
			if v != nil && !validVersionFor(ecosystemField(x.Ecosystem), *v) {
				fail(w, 422, "validation_failed")
				return
			}
		}
		if rg.Introduced != nil && rg.Fixed != nil {
			cmp, _ := version.Compare(version.Ecosystem(ecosystemField(x.Ecosystem)), *rg.Introduced, *rg.Fixed)
			if cmp >= 0 {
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
	adv := &advisory{ID: x.ID, Ecosystem: ecosystemField(x.Ecosystem), Package: x.Package, RangeJSON: x.Ranges, InitialRanges: append([]rangeJSON(nil), x.Ranges...), Severity: x.Severity, InitialSeverity: x.Severity, Likelihood: x.Likelihood, Day: x.Day, PublishedSeq: a.nextMoment()}
	a.s.Advisories[x.ID] = adv
	if a.advisoriesByPkg == nil || a.deploymentsByPkg == nil {
		a.rebuildHistoryIndexes()
	} else {
		pkg := packageKey(ecosystemField(adv.Ecosystem), adv.Package)
		a.advisoriesByPkg[pkg] = append(a.advisoriesByPkg[pkg], adv.ID)
		sort.Strings(a.advisoriesByPkg[pkg])
	}
	a.s.Highest = x.Day
	a.rebuildAdvisoryPairs(x.ID)
	writeJSON(w, 201, map[string]any{"advisory": a.advisoryJSON(adv)})
}

func (a *app) advisoryJSON(v *advisory) map[string]any {
	return map[string]any{"advisory_id": v.ID, "ecosystem": ecosystemField(v.Ecosystem), "package": v.Package, "ranges": v.RangeJSON, "severity": v.Severity, "likelihood": v.Likelihood, "published_day": v.Day, "exploited_day": v.Exploited, "amended_day": v.AmendedDay, "withdrawn_day": v.WithdrawnDay}
}

type dayBody struct {
	Day int `json:"day"`
}
type exploitBody struct {
	Day   int  `json:"day"`
	Since *int `json:"since,omitempty"`
}

func (a *app) exploit(w http.ResponseWriter, b []byte, id string) {
	var x exploitBody
	if decode(b, &x) != nil || x.Day < 0 {
		fail(w, 422, "validation_failed")
		return
	}
	if x.Day < a.s.Highest {
		fail(w, 409, "stale_time")
		return
	}
	v := a.s.Advisories[id]
	if v.WithdrawnDay != nil {
		fail(w, 409, "withdrawn")
		return
	}
	if v.Exploited != nil {
		fail(w, 409, "already_exploited")
		return
	}
	if x.Since != nil {
		if *x.Since < v.Day {
			fail(w, 409, "before_publication")
			return
		}
		v.Exploited = x.Since
	} else {
		v.Exploited = &x.Day
	}
	v.ExploitedSeq = a.nextMoment()
	a.s.Highest = x.Day
	writeJSON(w, 200, map[string]any{"advisory": a.advisoryJSON(v)})
}

type amendmentBody struct {
	Day      int         `json:"day"`
	Ranges   []rangeJSON `json:"ranges"`
	Severity *int        `json:"severity"`
}
type acceptanceBody struct {
	DeploymentID string `json:"deployment_id"`
	AdvisoryID   string `json:"advisory_id"`
	Until        int    `json:"until"`
	Day          int    `json:"day"`
}

func (a *app) amend(w http.ResponseWriter, b []byte, id string) {
	var x amendmentBody
	if decode(b, &x) != nil || x.Day < 0 || x.Ranges == nil && x.Severity == nil {
		fail(w, 422, "validation_failed")
		return
	}
	v := a.s.Advisories[id]
	if x.Day < a.s.Highest {
		fail(w, 409, "stale_time")
		return
	}
	if v.WithdrawnDay != nil {
		fail(w, 409, "withdrawn")
		return
	}
	if x.Ranges != nil {
		if len(x.Ranges) < 1 || len(x.Ranges) > 10 || !rangeObjectsValidFor(b, "ranges") {
			fail(w, 422, "validation_failed")
			return
		}
		eco := ecosystemField(v.Ecosystem)
		for _, rg := range x.Ranges {
			for _, ver := range []*string{rg.Introduced, rg.Fixed} {
				if ver != nil && !validVersionFor(eco, *ver) {
					fail(w, 422, "validation_failed")
					return
				}
			}
			if rg.Introduced != nil && rg.Fixed != nil {
				cmp, err := version.Compare(version.Ecosystem(eco), *rg.Introduced, *rg.Fixed)
				if err != nil || cmp >= 0 {
					fail(w, 422, "validation_failed")
					return
				}
			}
		}
	}
	am := amendmentRecord{Day: x.Day, Sequence: a.nextMoment(), Severity: x.Severity}
	if x.Ranges != nil {
		am.Ranges = append([]rangeJSON(nil), x.Ranges...)
		v.RangeJSON = am.Ranges
	}
	if x.Severity != nil {
		v.Severity = *x.Severity
	}
	v.AmendedDay = &x.Day
	v.Amendments = append(v.Amendments, am)
	a.s.Highest = x.Day
	a.rebuildAdvisoryPairs(id)
	writeJSON(w, 200, map[string]any{"advisory": a.advisoryJSON(v)})
}
func (a *app) withdraw(w http.ResponseWriter, b []byte, id string) {
	var x dayBody
	if decode(b, &x) != nil || x.Day < 0 {
		fail(w, 422, "validation_failed")
		return
	}
	v := a.s.Advisories[id]
	if x.Day < a.s.Highest {
		fail(w, 409, "stale_time")
		return
	}
	if v.WithdrawnDay != nil {
		fail(w, 409, "withdrawn")
		return
	}
	v.WithdrawnDay = &x.Day
	v.WithdrawnSeq = a.nextMoment()
	a.s.Highest = x.Day
	a.rebuildAdvisoryPairs(id)
	writeJSON(w, 200, map[string]any{"advisory": a.advisoryJSON(v)})
}
func (a *app) accept(w http.ResponseWriter, b []byte, c caller) {
	var x acceptanceBody
	if decode(b, &x) != nil || x.Day < 0 || x.Until < x.Day {
		fail(w, 422, "validation_failed")
		return
	}
	d := a.s.Deployments[x.DeploymentID]
	if d == nil || c.Role == "team" && d.TeamID != c.TeamID {
		fail(w, 404, "not_found")
		return
	}
	if x.Day < a.s.Highest {
		fail(w, 409, "stale_time")
		return
	}
	if _, ok := a.s.Exposures[exposureKey(x.DeploymentID, x.AdvisoryID)]; !ok {
		fail(w, 409, "not_exposed")
		return
	}
	acc := acceptanceRecord{DeploymentID: x.DeploymentID, AdvisoryID: x.AdvisoryID, From: x.Day, Until: x.Until, Sequence: a.nextMoment()}
	a.s.Acceptances = append(a.s.Acceptances, acc)
	if a.acceptancesByPair == nil {
		a.acceptancesByPair = make(map[exposurePairKey][]acceptanceRecord)
	}
	pair := exposurePairKey{deployment: acc.DeploymentID, advisory: acc.AdvisoryID}
	a.acceptancesByPair[pair] = append(a.acceptancesByPair[pair], acc)
	a.s.Highest = x.Day
	writeJSON(w, 201, map[string]any{"acceptance": map[string]any{"deployment_id": acc.DeploymentID, "advisory_id": acc.AdvisoryID, "from": acc.From, "until": acc.Until}})
}

type scanBody struct {
	Day      int `json:"day"`
	Packages []struct {
		Ecosystem string `json:"ecosystem"`
		Package   string `json:"package"`
		Version   string `json:"version"`
	} `json:"packages"`
}

func (a *app) scan(w http.ResponseWriter, b []byte, id string) {
	profile := os.Getenv("WRITE_TIMING") == "1"
	started := time.Now()
	var x scanBody
	if decode(b, &x) != nil || x.Day < 0 || x.Packages == nil {
		fail(w, 422, "validation_failed")
		return
	}
	next := map[string]string{}
	for _, p := range x.Packages {
		e := ecosystemField(p.Ecosystem)
		pk := packageKey(e, p.Package)
		if !validPkg(p.Package) || !version.ValidEcosystem(version.Ecosystem(e)) || !validVersionFor(e, p.Version) || next[pk] != "" {
			fail(w, 422, "validation_failed")
			return
		}
		next[pk] = p.Version
	}
	minimumDay := a.s.Highest - 14
	if minimumDay < a.s.ScanFloor {
		minimumDay = a.s.ScanFloor
	}
	if x.Day < minimumDay {
		fail(w, 409, "stale_time")
		return
	}
	for p, v := range next {
		e, _, _ := splitPackageKey(p)
		known := false
		for released := range a.s.Releases[p] {
			if cmp, _ := version.Compare(version.Ecosystem(e), released, v); cmp == 0 {
				known = true
				break
			}
		}
		if !known {
			fail(w, 409, "unknown_release")
			return
		}
	}
	validatedAt := time.Now()
	d := a.s.Deployments[id]
	newCurrent := d.LastScan == nil || x.Day >= *d.LastScan
	if newCurrent {
		d.Packages = next
		d.LastScan = &x.Day
	}
	if a.scansByDeployment == nil || a.scansByPackage == nil || a.deploymentsByPkg == nil || a.scanPackagesByDeploy == nil {
		a.rebuildHistoryIndexes()
	}
	scan := scanRecord{DeploymentID: id, Day: x.Day, Sequence: a.nextMoment(), Packages: clonePackages(next)}
	a.s.Scans = append(a.s.Scans, scan)
	inserted := len(a.s.Scans) - 1
	indexes := a.scansByDeployment[id]
	position := sort.Search(len(indexes), func(i int) bool {
		prior := a.s.Scans[indexes[i]]
		return prior.Day > scan.Day || prior.Day == scan.Day && prior.Sequence > scan.Sequence
	})
	indexes = append(indexes, 0)
	copy(indexes[position+1:], indexes[position:])
	indexes[position] = inserted
	a.scansByDeployment[id] = indexes
	changedPackages := a.changedScanPackages(id, inserted)
	for pkg := range next {
		if a.deploymentsByPkg[pkg] == nil {
			a.deploymentsByPkg[pkg] = make(map[string]struct{})
		}
		a.deploymentsByPkg[pkg][id] = struct{}{}
		if a.scanPackagesByDeploy[id] == nil {
			a.scanPackagesByDeploy[id] = make(map[string]struct{})
		}
		a.scanPackagesByDeploy[id][pkg] = struct{}{}
	}
	a.insertScanPackageIndexes(id, position, inserted, next)
	indexedAt := time.Now()
	if x.Day > a.s.Highest {
		a.s.Highest = x.Day
	}
	a.rebuildPairsForPackages(id, changedPackages)
	finished := time.Now()
	if profile && finished.Sub(started) > 25*time.Millisecond {
		log.Printf("scan timing deployment=%s day=%d validation=%s index=%s reconcile=%s total=%s", id, x.Day, validatedAt.Sub(started), indexedAt.Sub(validatedAt), finished.Sub(indexedAt), finished.Sub(started))
	}
	writeJSON(w, 200, map[string]any{"deployment": a.deploymentJSON(d)})
}

type pairReplayEvent struct {
	day     int
	seq     uint64
	kind    byte
	version string
	amend   *amendmentRecord
}

func (a *app) replayExposurePair(dep, aid string, day int, cutoff uint64) []exposure {
	adv := a.s.Advisories[aid]
	if adv == nil {
		return nil
	}
	pkg := packageKey(ecosystemField(adv.Ecosystem), adv.Package)
	scanIndexes := a.scansByPackage[deploymentPackageKey{deployment: dep, packageKey: pkg}]
	return a.replayExposurePairFromScans(dep, aid, day, cutoff, scanIndexes)
}

// replayExposurePairUnindexed is the deliberately simple oracle for tests and
// diagnostics. Production uses the package index; this replays the complete
// deployment scan timeline so differential tests can detect an unsafe index.
func (a *app) replayExposurePairUnindexed(dep, aid string, day int, cutoff uint64) []exposure {
	return a.replayExposurePairFromScans(dep, aid, day, cutoff, a.scansByDeployment[dep])
}

func (a *app) replayExposurePairFromScans(dep, aid string, day int, cutoff uint64, scanIndexes []int) []exposure {
	adv := a.s.Advisories[aid]
	if adv == nil {
		return nil
	}
	pkg := packageKey(ecosystemField(adv.Ecosystem), adv.Package)
	events := make([]pairReplayEvent, 0, len(scanIndexes)+len(adv.Amendments)+2)
	for _, i := range scanIndexes {
		scan := &a.s.Scans[i]
		if scan.Day <= day && scan.Sequence < cutoff {
			events = append(events, pairReplayEvent{day: scan.Day, seq: scan.Sequence, kind: 's', version: scan.Packages[pkg]})
		}
	}
	if adv.Day <= day && adv.PublishedSeq < cutoff {
		events = append(events, pairReplayEvent{day: adv.Day, seq: adv.PublishedSeq, kind: 'p'})
	}
	for i := range adv.Amendments {
		am := &adv.Amendments[i]
		if am.Ranges != nil && am.Day <= day && am.Sequence < cutoff {
			events = append(events, pairReplayEvent{day: am.Day, seq: am.Sequence, kind: 'a', amend: am})
		}
	}
	if adv.WithdrawnDay != nil && *adv.WithdrawnDay <= day && adv.WithdrawnSeq < cutoff {
		events = append(events, pairReplayEvent{day: *adv.WithdrawnDay, seq: adv.WithdrawnSeq, kind: 'w'})
	}
	sort.Slice(events, func(i, j int) bool {
		if events[i].day != events[j].day {
			return events[i].day < events[j].day
		}
		return events[i].seq < events[j].seq
	})
	ranges := adv.InitialRanges
	if len(ranges) == 0 {
		ranges = adv.RangeJSON
	}
	versionText := ""
	if len(a.scansByDeployment[dep]) == 0 {
		if deployment := a.s.Deployments[dep]; deployment != nil {
			versionText = deployment.Packages[pkg]
		}
	}
	published, withdrawn, open := false, false, false
	openedDay, openIndex := 0, -1
	rows := make([]exposure, 0, 2)
	evaluate := func(moment int) {
		vulnerable := published && !withdrawn && versionText != "" && containsVersionRanges(adv, ranges, versionText)
		if vulnerable && !open {
			openedDay = moment
			rows = append(rows, exposure{DeploymentID: dep, AdvisoryID: aid, Ecosystem: ecosystemField(adv.Ecosystem), Package: adv.Package, Version: versionText, OpenedDay: openedDay, FixBy: openedDay + severityDelay(adv.Severity)})
			openIndex = len(rows) - 1
			open = true
			return
		}
		if !vulnerable && open {
			closed := moment
			rows[openIndex].ClosedDay = &closed
			open = false
			openIndex = -1
			return
		}
		if vulnerable && open && rows[openIndex].Version != versionText {
			closed := moment
			previous := rows[openIndex]
			rows[openIndex].ClosedDay = &closed
			previous.Version = versionText
			previous.ClosedDay = nil
			rows = append(rows, previous)
			openIndex = len(rows) - 1
		}
	}
	for _, event := range events {
		switch event.kind {
		case 's':
			versionText = event.version
		case 'p':
			published = true
			ranges = adv.InitialRanges
		case 'a':
			ranges = event.amend.Ranges
		case 'w':
			withdrawn = true
		}
		evaluate(event.day)
	}
	return rows
}

func (a *app) rebuildExposurePairs(pairs map[exposurePairKey]struct{}) {
	if len(pairs) == 0 {
		return
	}
	if a.exposureHistoryByPair == nil {
		a.rebuildHistoryIndexes()
	}
	for pair := range pairs {
		id := a.exposurePairID(pair)
		oldRows := a.exposureHistoryByPair[pair]
		if !a.recoveringWAL {
			a.setExposurePairTimeline(id, oldRows, false)
		}
		delete(a.s.Exposures, exposureKey(pair.deployment, pair.advisory))
		rows := a.replayExposurePair(pair.deployment, pair.advisory, a.s.Highest, ^uint64(0))
		a.exposureHistoryByPair[pair] = rows
		if !a.recoveringWAL {
			a.setExposurePairTimeline(id, rows, true)
		}
		for _, e := range rows {
			if e.ClosedDay == nil {
				e.AcceptedUntil = a.acceptedUntil(pair.deployment, pair.advisory, a.s.Highest)
				a.s.Exposures[exposureKey(pair.deployment, pair.advisory)] = e
			}
		}
	}
}

func (a *app) rebuildAdvisoryPairs(aid string) {
	adv := a.s.Advisories[aid]
	if adv == nil {
		return
	}
	if a.deploymentsByPkg == nil {
		a.rebuildHistoryIndexes()
	}
	pkg := packageKey(ecosystemField(adv.Ecosystem), adv.Package)
	pairs := make(map[exposurePairKey]struct{}, len(a.deploymentsByPkg[pkg]))
	for dep := range a.deploymentsByPkg[pkg] {
		pairs[exposurePairKey{deployment: dep, advisory: aid}] = struct{}{}
	}
	a.rebuildExposurePairs(pairs)
}

func (a *app) changedScanPackages(dep string, inserted int) map[string]struct{} {
	indexes := a.scansByDeployment[dep]
	scan := a.s.Scans[inserted]
	position := sort.Search(len(indexes), func(i int) bool {
		candidate := a.s.Scans[indexes[i]]
		return candidate.Day > scan.Day || candidate.Day == scan.Day && candidate.Sequence >= scan.Sequence
	})
	if position >= len(indexes) || indexes[position] != inserted {
		return map[string]struct{}{}
	}
	previous := map[string]string{}
	if position > 0 {
		previous = a.s.Scans[indexes[position-1]].Packages
	}
	current := a.s.Scans[inserted].Packages
	var next map[string]string
	if position >= 0 && position+1 < len(indexes) {
		next = a.s.Scans[indexes[position+1]].Packages
	}
	changed := make(map[string]struct{})
	for pkg, version := range previous {
		if current[pkg] != version {
			changed[pkg] = struct{}{}
		}
	}
	for pkg, version := range current {
		if previous[pkg] != version {
			changed[pkg] = struct{}{}
		}
	}
	// The old successor transition may have changed from a no-op to a change
	// (or vice versa) after inserting this scan, so include both sides.
	for pkg, version := range current {
		if next[pkg] != version {
			changed[pkg] = struct{}{}
		}
	}
	for pkg, version := range next {
		if current[pkg] != version {
			changed[pkg] = struct{}{}
		}
	}
	return changed
}

// insertScanPackageIndexes inserts only the new scan into each package's
// cutoff-safe suffix index. Rebuilding the full deployment index on every scan
// made WAL recovery quadratic in the number of historical scans.
func (a *app) insertScanPackageIndexes(dep string, position, inserted int, current map[string]string) {
	indexes := a.scansByDeployment[dep]
	for pkg := range a.scanPackagesByDeploy[dep] {
		key := deploymentPackageKey{deployment: dep, packageKey: pkg}
		list := a.scansByPackage[key]
		firstPos := len(indexes)
		if len(list) > 0 {
			first := a.s.Scans[list[0]]
			firstPos = sort.Search(len(indexes), func(i int) bool {
				candidate := a.s.Scans[indexes[i]]
				return candidate.Day > first.Day || candidate.Day == first.Day && candidate.Sequence >= first.Sequence
			})
		}
		_, present := current[pkg]
		if present && firstPos > position {
			// A late scan can establish this package before scans that were
			// already accepted. Those successors become part of the package's
			// cutoff-safe suffix even though they were absent when first indexed.
			a.scansByPackage[key] = append([]int(nil), indexes[position:]...)
			continue
		}
		include := firstPos <= position
		if !include {
			continue
		}
		at := sort.Search(len(list), func(i int) bool {
			candidate := a.s.Scans[list[i]]
			insertedScan := a.s.Scans[inserted]
			return candidate.Day > insertedScan.Day || candidate.Day == insertedScan.Day && candidate.Sequence >= insertedScan.Sequence
		})
		list = append(list, 0)
		copy(list[at+1:], list[at:])
		list[at] = inserted
		a.scansByPackage[key] = list
	}
}

func (a *app) rebuildPairsForPackages(dep string, packages map[string]struct{}) {
	if a.advisoriesByPkg == nil {
		a.rebuildHistoryIndexes()
	}
	pairs := make(map[exposurePairKey]struct{})
	for pkg := range packages {
		for _, aid := range a.advisoriesByPkg[pkg] {
			pairs[exposurePairKey{deployment: dep, advisory: aid}] = struct{}{}
		}
	}
	a.rebuildExposurePairs(pairs)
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
	var crit *int
	if x.Criticality != nil {
		v := *x.Criticality
		crit = &v
	}
	var windows *[]int
	if x.Windows != nil {
		v := append([]int{}, (*x.Windows)...)
		windows = &v
	}
	a.s.Changes = append(a.s.Changes, changeRecord{DeploymentID: id, Day: x.Day, Sequence: a.nextMoment(), Criticality: crit, Windows: windows})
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

func (a *app) getDeployment(w http.ResponseWriter, r *http.Request, id string) {
	asOf, ok := parseAsOf(r, a.s.Highest, a.s.AsOfFloor)
	if !ok {
		fail(w, 422, "validation_failed")
		return
	}
	d := a.s.Deployments[id]
	if asOf != nil {
		d = a.deploymentAt(d, *asOf)
	}
	writeJSON(w, 200, map[string]any{"deployment": a.deploymentJSON(d)})
}

func parseAsOf(r *http.Request, highest, floor int) (*int, bool) {
	values, ok := r.URL.Query()["as_of"]
	if !ok {
		return nil, true
	}
	if len(values) != 1 || !regexp.MustCompile(`^[0-9]+$`).MatchString(values[0]) {
		return nil, false
	}
	n, err := strconv.Atoi(values[0])
	if err != nil || n < floor || n > highest {
		return nil, false
	}
	return &n, true
}

func (a *app) deploymentAt(d *deployment, day int) *deployment {
	return a.deploymentViewsAt(day)[d.ID]
}

func (a *app) deploymentViewsAt(day int) map[string]*deployment {
	return a.deploymentViewsAtBefore(day, ^uint64(0))
}
func (a *app) deploymentViewsAtBefore(day int, cutoff uint64) map[string]*deployment {
	if a.scansByDeployment == nil {
		a.rebuildHistoryIndexes()
	}
	views := make(map[string]*deployment, len(a.s.Deployments))
	for id, d := range a.s.Deployments {
		base, ok := a.s.InitialDeployments[id]
		if !ok {
			base = deploymentSnapshot{Criticality: d.Criticality, Windows: d.Windows}
		}
		view := &deployment{ID: d.ID, TeamID: d.TeamID, Criticality: base.Criticality, Windows: append([]int{}, base.Windows...), Packages: map[string]string{}}
		var latest *scanRecord
		for _, i := range a.scansByDeployment[id] {
			scan := &a.s.Scans[i]
			if scan.Day <= day && scan.Sequence < cutoff && (latest == nil || scan.Day > latest.Day || scan.Day == latest.Day && scan.Sequence >= latest.Sequence) {
				latest = scan
			}
		}
		if latest != nil {
			view.Packages = clonePackages(latest.Packages)
			scanDay := latest.Day
			view.LastScan = &scanDay
		} else if len(a.scansByDeployment[id]) == 0 {
			view.Packages = clonePackages(d.Packages)
			if d.LastScan != nil {
				scanDay := *d.LastScan
				view.LastScan = &scanDay
			}
		}
		var criticalityChange, windowsChange *changeRecord
		for i := range a.s.Changes {
			ch := &a.s.Changes[i]
			if ch.DeploymentID != id || ch.Day > day || ch.Sequence >= cutoff {
				continue
			}
			newerThan := func(previous *changeRecord) bool {
				// Sequence is zero on legacy/imported records. Preserve their
				// serialized slice order when both day and sequence tie.
				return previous == nil || ch.Day > previous.Day || ch.Day == previous.Day && ch.Sequence >= previous.Sequence
			}
			if ch.Criticality != nil && newerThan(criticalityChange) {
				criticalityChange = ch
			}
			if ch.Windows != nil && newerThan(windowsChange) {
				windowsChange = ch
			}
		}
		if criticalityChange != nil {
			view.Criticality = *criticalityChange.Criticality
		}
		if windowsChange != nil {
			view.Windows = append([]int{}, (*windowsChange.Windows)...)
		}
		views[id] = view
	}
	return views
}

func (a *app) exposuresAt(day int) []exposure {
	return a.exposuresAtBefore(day, ^uint64(0))
}
func (a *app) exposuresAtBefore(day int, cutoff uint64) []exposure {
	if cutoff == ^uint64(0) {
		if day >= a.s.Highest {
			rows := make([]exposure, 0, len(a.s.Exposures))
			for _, e := range a.s.Exposures {
				rows = append(rows, e)
			}
			return rows
		}
		return a.memoizedAsOf(day).rows
	}
	return a.knownExposuresAtBefore(day, cutoff)
}

func (a *app) exposureIntervalsAt(day int) []exposure {
	// ExposureHistory may contain several version segments for one continuous
	// exposure. Each segment keeps the exposure's original OpenedDay, so its
	// effective start is the previous segment's close. Select only the segment
	// that was current at the end of the requested day.
	if a.exposureHistoryByPair == nil {
		a.rebuildHistoryIndexes()
	}
	if day >= 0 && day < len(a.exposurePairBitsByDay) {
		rowCount := 0
		for _, word := range a.exposurePairBitsByDay[day] {
			rowCount += bits.OnesCount64(word)
		}
		rows := make([]exposure, 0, rowCount)
		for wordIndex, word := range a.exposurePairBitsByDay[day] {
			for word != 0 {
				bit := bits.TrailingZeros64(word)
				id := wordIndex*64 + bit
				if id < len(a.exposurePairsByID) {
					pair := a.exposurePairsByID[id]
					if e, ok := exposureSegmentAtDay(a.exposureHistoryByPair[pair], day); ok {
						rows = append(rows, e)
					}
				}
				word &= word - 1
			}
		}
		return rows
	}
	rows := make([]exposure, 0, len(a.s.Exposures))
	for _, segments := range a.exposureHistoryByPair {
		// Effective starts are nondecreasing within the ordered pair timeline.
		// Find the last segment that had begun by `day`; unlike rebuilding two
		// all-pair maps, this performs only a logarithmic search per pair.
		idx := sort.Search(len(segments), func(i int) bool {
			start := segments[i].OpenedDay
			if i > 0 && segments[i-1].OpenedDay == segments[i].OpenedDay && segments[i-1].ClosedDay != nil {
				start = *segments[i-1].ClosedDay
			}
			return start > day
		})
		if idx == 0 {
			continue
		}
		e := segments[idx-1]
		if e.ClosedDay == nil || day < *e.ClosedDay {
			rows = append(rows, e)
		}
	}
	return rows
}

func exposureSegmentAtDay(segments []exposure, day int) (exposure, bool) {
	idx := sort.Search(len(segments), func(i int) bool {
		start := segments[i].OpenedDay
		if i > 0 && segments[i-1].OpenedDay == segments[i].OpenedDay && segments[i-1].ClosedDay != nil {
			start = *segments[i-1].ClosedDay
		}
		return start > day
	})
	if idx == 0 {
		return exposure{}, false
	}
	e := segments[idx-1]
	return e, e.ClosedDay == nil || day < *e.ClosedDay
}

func (a *app) knownExposuresAtBefore(day int, cutoff uint64) []exposure {
	if a.scansByPackage == nil || a.advisoriesByPkg == nil || a.deploymentsByPkg == nil {
		a.rebuildHistoryIndexes()
	}
	if cutoff != ^uint64(0) {
		if world := a.knownWorldFor(day, cutoff); world != nil {
			return append([]exposure(nil), world.rows...)
		}
	}
	rows := make([]exposure, 0, len(a.s.Exposures))
	for aid, adv := range a.s.Advisories {
		if adv.Day > day || adv.PublishedSeq >= cutoff {
			continue
		}
		pkg := packageKey(ecosystemField(adv.Ecosystem), adv.Package)
		for dep := range a.deploymentsByPkg[pkg] {
			scans := a.scansByPackage[deploymentPackageKey{deployment: dep, packageKey: pkg}]
			touched := false
			for _, i := range scans {
				scan := a.s.Scans[i]
				if scan.Day <= day && scan.Sequence < cutoff {
					touched = true
					break
				}
			}
			if !touched {
				continue
			}
			for _, interval := range a.replayExposurePair(dep, aid, day, cutoff) {
				if interval.OpenedDay <= day && (interval.ClosedDay == nil || day < *interval.ClosedDay) {
					rows = append(rows, interval)
				}
			}
		}
	}
	return rows
}

func (a *app) knownWorldFor(day int, cutoff uint64) *knownWorld {
	store := a.knownWorldStore
	if store == nil {
		return a.buildKnownWorld(day, cutoff)
	}
	key := knownWorldKey{epoch: a.knownEpoch, day: day, cutoff: cutoff}
	store.mu.Lock()
	if element := store.entries[key]; element != nil {
		store.order.MoveToFront(element)
		world := element.Value.(knownWorldEntry).world
		store.mu.Unlock()
		return world
	}
	if flight := store.flights[key]; flight != nil {
		store.mu.Unlock()
		<-flight.done
		return flight.world
	}
	flight := &knownWorldFlight{done: make(chan struct{})}
	store.flights[key] = flight
	store.mu.Unlock()

	world := a.buildKnownWorld(day, cutoff)
	store.mu.Lock()
	flight.world = world
	if world != nil && world.bytes <= maxKnownWorldBytes {
		for store.bytes+world.bytes > maxKnownWorldBytes && store.order.Len() > 0 {
			oldest := store.order.Back()
			entry := oldest.Value.(knownWorldEntry)
			store.bytes -= entry.world.bytes
			delete(store.entries, entry.key)
			store.order.Remove(oldest)
		}
		entry := store.order.PushFront(knownWorldEntry{key: key, world: world})
		store.entries[key] = entry
		store.bytes += world.bytes
	}
	delete(store.flights, key)
	close(flight.done)
	store.mu.Unlock()
	return world
}

func (a *app) knownWorldCached(day int, cutoff uint64) bool {
	store := a.knownWorldStore
	if store == nil {
		return false
	}
	key := knownWorldKey{epoch: a.knownEpoch, day: day, cutoff: cutoff}
	store.mu.Lock()
	defer store.mu.Unlock()
	if element := store.entries[key]; element != nil {
		store.order.MoveToFront(element)
		return true
	}
	return false
}

func (a *app) buildKnownWorld(day int, cutoff uint64) *knownWorld {
	a.knownWorldBuilds.Add(1)
	if a.exposureHistoryByPair == nil || a.scansByDeployment == nil || a.advisoriesByPkg == nil || a.deploymentsByPkg == nil {
		a.rebuildHistoryIndexes()
	}
	touched := make(map[exposurePairKey]struct{})
	touchedDeployments := make(map[string]struct{})
	for _, scan := range a.s.Scans {
		if scan.Sequence >= cutoff && scan.Day <= day {
			touchedDeployments[scan.DeploymentID] = struct{}{}
		}
	}
	for dep := range touchedDeployments {
		packages := make(map[string]struct{})
		for _, index := range a.scansByDeployment[dep] {
			scan := a.s.Scans[index]
			if scan.Day > day {
				continue
			}
			for pkg := range scan.Packages {
				packages[pkg] = struct{}{}
			}
		}
		if deployment := a.s.Deployments[dep]; deployment != nil {
			for pkg := range deployment.Packages {
				packages[pkg] = struct{}{}
			}
		}
		for pkg := range packages {
			for _, aid := range a.advisoriesByPkg[pkg] {
				touched[exposurePairKey{deployment: dep, advisory: aid}] = struct{}{}
			}
		}
	}
	for aid, adv := range a.s.Advisories {
		changed := adv.PublishedSeq >= cutoff && adv.Day <= day
		for _, amendment := range adv.Amendments {
			if amendment.Sequence >= cutoff && amendment.Day <= day {
				changed = true
				break
			}
		}
		if adv.WithdrawnDay != nil && adv.WithdrawnSeq >= cutoff && *adv.WithdrawnDay <= day {
			changed = true
		}
		if !changed {
			continue
		}
		pkg := packageKey(ecosystemField(adv.Ecosystem), adv.Package)
		for dep := range a.deploymentsByPkg[pkg] {
			touched[exposurePairKey{deployment: dep, advisory: aid}] = struct{}{}
		}
	}

	world := &knownWorld{rows: make([]exposure, 0, len(a.s.Exposures))}
	appendActive := func(segments []exposure) {
		var previous exposure
		hasPrevious := false
		for _, e := range segments {
			start := e.OpenedDay
			if hasPrevious && previous.OpenedDay == e.OpenedDay && previous.ClosedDay != nil {
				start = *previous.ClosedDay
			}
			previous = e
			hasPrevious = true
			if start <= day && (e.ClosedDay == nil || day < *e.ClosedDay) {
				world.rows = append(world.rows, e)
			}
		}
	}
	for pair, segments := range a.exposureHistoryByPair {
		if _, changed := touched[pair]; !changed {
			appendActive(segments)
		}
	}
	for pair := range touched {
		appendActive(a.replayExposurePair(pair.deployment, pair.advisory, day, cutoff))
	}
	world.bytes = len(world.rows) * 240
	for _, row := range world.rows {
		world.bytes += len(row.DeploymentID) + len(row.AdvisoryID) + len(row.Package) + len(row.Ecosystem) + len(row.Version)
	}
	if world.bytes > maxKnownWorldBytes {
		return nil
	}
	return world
}
func (a *app) acceptedUntil(deploymentID, advisoryID string, day int) *int {
	return a.acceptedUntilBefore(deploymentID, advisoryID, day, ^uint64(0))
}
func (a *app) acceptedUntilBefore(deploymentID, advisoryID string, day int, cutoff uint64) *int {
	var highest *int
	acceptances := a.acceptancesByPair[exposurePairKey{deployment: deploymentID, advisory: advisoryID}]
	if a.acceptancesByPair == nil {
		for _, v := range a.s.Acceptances {
			if v.Sequence >= cutoff {
				continue
			}
			if v.DeploymentID == deploymentID && v.AdvisoryID == advisoryID && v.From <= day && day <= v.Until && (highest == nil || v.Until > *highest) {
				n := v.Until
				highest = &n
			}
		}
		return highest
	}
	for _, v := range acceptances {
		if v.Sequence >= cutoff {
			continue
		}
		if v.From <= day && day <= v.Until && (highest == nil || v.Until > *highest) {
			n := v.Until
			highest = &n
		}
	}
	return highest
}
func (a *app) advisoryAt(id string, day int) *advisory {
	return a.advisoryAtBefore(id, day, ^uint64(0))
}
func (a *app) advisoryAtBefore(id string, day int, cutoff uint64) *advisory {
	v := a.s.Advisories[id]
	if v == nil {
		return nil
	}
	c := *v
	if len(v.InitialRanges) > 0 {
		c.RangeJSON = append([]rangeJSON(nil), v.InitialRanges...)
		c.Severity = v.InitialSeverity
	}
	if c.PublishedSeq >= cutoff || c.Day > day {
		return nil
	}
	for _, am := range v.Amendments {
		if am.Day > day || am.Sequence >= cutoff {
			continue
		}
		if am.Ranges != nil {
			c.RangeJSON = append([]rangeJSON(nil), am.Ranges...)
		}
		if am.Severity != nil {
			c.Severity = *am.Severity
		}
	}
	if c.ExploitedSeq >= cutoff || c.Exploited != nil && *c.Exploited > day {
		c.Exploited = nil
	}
	if c.WithdrawnSeq >= cutoff || c.WithdrawnDay != nil && *c.WithdrawnDay > day {
		c.WithdrawnDay = nil
	}
	return &c
}
func severityDelay(severity int) int {
	if severity >= 90 {
		return 7
	}
	if severity < 40 {
		return 180
	}
	if severity < 70 {
		return 90
	}
	return 30
}
func (a *app) knownValid(r *http.Request, asOf *int) bool {
	values, has := r.URL.Query()["known"]
	if !has {
		return true
	}
	if asOf == nil || len(values) != 1 || !regexp.MustCompile(`^[0-9]+$`).MatchString(values[0]) {
		return false
	}
	n, err := strconv.Atoi(values[0])
	return err == nil && n >= *asOf && n >= a.s.ScanFloor && n <= a.s.Highest
}
func (a *app) knownCutoff(r *http.Request) uint64 {
	values := r.URL.Query()["known"]
	if len(values) == 0 {
		return ^uint64(0)
	}
	n, _ := strconv.Atoi(values[0])
	cutoff := ^uint64(0)
	for _, ev := range a.s.KnownEvents {
		if ev.Day > n && ev.Sequence < cutoff {
			cutoff = ev.Sequence
		}
	}
	if cutoff == ^uint64(0) {
		// No accepted request is later than this known day yet. Use the exclusive
		// end of the current event prefix as its cache key. If a later-day event
		// arrives, its sequence equals this value and therefore fixes the same
		// prefix; a same-day event advances the key and correctly rebuilds it.
		if a.s.MomentSequence < ^uint64(0) {
			return a.s.MomentSequence + 1
		}
	}
	return cutoff
}
func (a *app) deploymentJSON(d *deployment) map[string]any {
	pk := make([]map[string]string, 0, len(d.Packages))
	keys := make([]string, 0, len(d.Packages))
	for p := range d.Packages {
		keys = append(keys, p)
	}
	sort.Strings(keys)
	for _, p := range keys {
		eco, name, _ := splitPackageKey(p)
		pk = append(pk, map[string]string{"ecosystem": eco, "package": name, "version": d.Packages[p]})
	}
	return map[string]any{"deployment_id": d.ID, "team_id": d.TeamID, "criticality": d.Criticality, "windows": d.Windows, "packages": pk, "last_scan_day": d.LastScan}
}
func (a *app) getAdvisory(w http.ResponseWriter, id string) {
	writeJSON(w, 200, map[string]any{"advisory": a.advisoryJSON(a.s.Advisories[id])})
}

func (a *app) getExposures(w http.ResponseWriter, r *http.Request, c caller) {
	q := r.URL.Query()
	ecosystemFilter := ""
	if values, ok := q["ecosystem"]; ok {
		if len(values) != 1 || !version.ValidEcosystem(version.Ecosystem(values[0])) {
			fail(w, 422, "validation_failed")
			return
		}
		ecosystemFilter = values[0]
	}
	limit := 100
	if values, ok := q["limit"]; ok {
		if len(values) != 1 || !regexp.MustCompile(`^[0-9]+$`).MatchString(values[0]) {
			fail(w, 422, "validation_failed")
			return
		}
		n, err := strconv.Atoi(values[0])
		if err != nil || n < 1 || n > 500 {
			fail(w, 422, "validation_failed")
			return
		}
		limit = n
	}
	after := ""
	afterDeployment, afterAdvisory := "", ""
	if values, ok := q["after"]; ok {
		if len(values) != 1 || !validPathCursor(values[0]) {
			fail(w, 422, "validation_failed")
			return
		}
		after = values[0]
		parts := strings.Split(after, "/")
		afterDeployment, afterAdvisory = parts[0], parts[1]
	}
	asOf, validAsOf := parseAsOf(r, a.s.Highest, a.s.AsOfFloor)
	if !validAsOf {
		fail(w, 422, "validation_failed")
		return
	}
	if !a.knownValid(r, asOf) {
		fail(w, 422, "validation_failed")
		return
	}
	cutoff := a.knownCutoff(r)
	depFilter := ""
	if values, ok := q["deployment_id"]; ok {
		if len(values) != 1 {
			fail(w, 422, "validation_failed")
			return
		}
		depFilter = values[0]
		d, exists := a.s.Deployments[depFilter]
		if !validID(depFilter) || !exists || c.Role == "team" && d.TeamID != c.TeamID {
			fail(w, 404, "not_found")
			return
		}
	}
	var source []exposure
	day := a.s.Highest
	if asOf != nil {
		day = *asOf
		source = a.exposuresAtBefore(day, cutoff)
	} else {
		source = a.exposuresAtBefore(day, cutoff)
	}
	sortedMemo := asOf != nil && cutoff == ^uint64(0) && day < a.s.Highest
	capacity := limit + 1
	if len(source) < capacity {
		capacity = len(source)
	}
	rows := make([]exposure, 0, capacity)
	start := 0
	if sortedMemo && after != "" {
		start = sort.Search(len(source), func(i int) bool {
			return source[i].DeploymentID > afterDeployment || source[i].DeploymentID == afterDeployment && source[i].AdvisoryID > afterAdvisory
		})
	}
	for i := start; i < len(source); i++ {
		e := source[i]
		if ecosystemFilter != "" && ecosystemField(e.Ecosystem) != ecosystemFilter {
			continue
		}
		d := a.s.Deployments[e.DeploymentID]
		if depFilter != "" && e.DeploymentID != depFilter {
			continue
		}
		if c.Role == "team" && d.TeamID != c.TeamID {
			continue
		}
		if after != "" && !(e.DeploymentID > afterDeployment || e.DeploymentID == afterDeployment && e.AdvisoryID > afterAdvisory) {
			continue
		}
		rows = append(rows, e)
		if sortedMemo && len(rows) > limit {
			break
		}
	}
	if !sortedMemo {
		sort.Slice(rows, func(i, j int) bool {
			if rows[i].DeploymentID != rows[j].DeploymentID {
				return rows[i].DeploymentID < rows[j].DeploymentID
			}
			return rows[i].AdvisoryID < rows[j].AdvisoryID
		})
	}
	hasMore := len(rows) > limit
	if hasMore {
		rows = rows[:limit]
	}
	out := make([]map[string]any, 0, len(rows))
	viaCache := make(map[string]map[string][]string)
	requirementsByPackage := make(map[string][]releaseRecord)
	var deploymentViews map[string]*deployment
	deploymentViews = a.deploymentViewsAtBefore(day, cutoff)
	for _, rel := range a.s.ReleaseRecords {
		requirementsByPackage[rel.PackageKey] = append(requirementsByPackage[rel.PackageKey], rel)
	}
	for _, e := range rows {
		adv := a.advisoryAtBefore(e.AdvisoryID, day, cutoff)
		if adv == nil {
			continue
		}
		e.FixBy = e.OpenedDay + severityDelay(adv.Severity)
		e.AcceptedUntil = a.acceptedUntilBefore(e.DeploymentID, e.AdvisoryID, day, cutoff)
		exploited := adv.Exploited != nil && (asOf == nil || *adv.Exploited <= day)
		dep := a.s.Deployments[e.DeploymentID]
		dep = deploymentViews[e.DeploymentID]
		pk := packageKey(ecosystemField(e.Ecosystem), e.Package)
		paths, ok := viaCache[e.DeploymentID]
		if !ok {
			paths = a.viaMapFor(dep.Packages, requirementsByPackage)
			viaCache[e.DeploymentID] = paths
		}
		via := paths[pk]
		if via == nil {
			via = []string{}
		}
		out = append(out, map[string]any{"deployment_id": e.DeploymentID, "advisory_id": e.AdvisoryID, "ecosystem": ecosystemField(e.Ecosystem), "package": e.Package, "version": e.Version, "via": via, "opened_day": e.OpenedDay, "fix_by": e.FixBy, "exploited": exploited, "overdue": day > e.FixBy && e.AcceptedUntil == nil, "accepted_until": e.AcceptedUntil})
	}
	writeJSON(w, 200, map[string]any{"exposures": out, "has_more": hasMore})
}
func (a *app) summary(w http.ResponseWriter, r *http.Request) {
	asOf, ok := parseAsOf(r, a.s.Highest, a.s.AsOfFloor)
	if !ok {
		fail(w, 422, "validation_failed")
		return
	}
	if !a.knownValid(r, asOf) {
		fail(w, 422, "validation_failed")
		return
	}
	cutoff := a.knownCutoff(r)
	day := a.s.Highest
	if asOf != nil {
		day = *asOf
	}
	if day >= a.s.Highest && cutoff == ^uint64(0) {
		totals := a.currentSummary(day)
		writeJSON(w, 200, map[string]any{"day": day, "open_exposures": totals.Open, "overdue": totals.Overdue, "exploited_open": totals.Exploited, "risk": totals.Risk})
		return
	}
	var totals summaryTotals
	if cutoff == ^uint64(0) && day < a.s.Highest {
		entry := a.memoizedAsOf(day)
		totals = a.memoizedAsOfSummary(entry, day, cutoff)
	} else {
		rows := a.exposuresAtBefore(day, cutoff)
		totals = a.summaryForRowsAtBefore(rows, day, cutoff)
	}
	writeJSON(w, 200, map[string]any{"day": day, "open_exposures": totals.Open, "overdue": totals.Overdue, "exploited_open": totals.Exploited, "risk": totals.Risk})
}

func (a *app) memoizedAsOfSummary(entry *asOfMemoEntry, day int, cutoff uint64) summaryTotals {
	entry.summaryMu.Lock()
	defer entry.summaryMu.Unlock()
	if !entry.summaryReady {
		started := time.Now()
		entry.summary = a.summaryForRowsAtBefore(entry.rows, day, cutoff)
		a.asOfMemoSummaryNanos.Add(uint64(time.Since(started)))
		entry.summaryReady = true
		a.asOfMemoSummaryBuilds.Add(1)
	}
	return entry.summary
}

func (a *app) summaryForRowsAtBefore(rows []exposure, day int, cutoff uint64) summaryTotals {
	totals := summaryTotals{Open: len(rows)}
	views := a.deploymentViewsAtBefore(day, cutoff)
	advisories := make(map[string]*advisory)
	for _, e := range rows {
		adv, ok := advisories[e.AdvisoryID]
		if !ok {
			adv = a.advisoryAtBefore(e.AdvisoryID, day, cutoff)
			advisories[e.AdvisoryID] = adv
		}
		if adv == nil {
			continue
		}
		d := views[e.DeploymentID]
		fixBy := e.OpenedDay + severityDelay(adv.Severity)
		accepted := a.acceptedUntilBefore(e.DeploymentID, e.AdvisoryID, day, cutoff)
		if day > fixBy && accepted == nil {
			totals.Overdue++
		}
		if adv.Exploited != nil && *adv.Exploited <= day {
			totals.Exploited++
		}
		if d != nil {
			weight := d.Criticality * adv.Severity
			if accepted != nil {
				weight = 0
			}
			if adv.Exploited != nil && *adv.Exploited <= day {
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
	if x.Day < a.s.Highest {
		fail(w, 409, "stale_time")
		return
	}
	if who.Role == "team" && a.s.Teams[who.TeamID] == "" {
		fail(w, 404, "not_found")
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
	profile := os.Getenv("PLAN_TIMING") == "1"
	inputStarted := time.Now()
	in, releaseText := a.policyInput(x.Day, x.Slots)
	inputTime := time.Since(inputStarted)
	planStarted := time.Now()
	ups := policy.Plan(in)
	planTime := time.Since(planStarted)
	checkStarted := time.Now()
	checkErr := policy.Check(in, ups)
	checkTime := time.Since(checkStarted)
	baselineTime := time.Duration(0)
	if checkErr != nil && !errors.Is(checkErr, policy.ErrUndecided) {
		baselineStarted := time.Now()
		ups = policy.Baseline(in)
		baselineTime = time.Since(baselineStarted)
	}
	if profile {
		log.Printf("plan timing day=%d input=%s plan=%s check=%s baseline=%s", x.Day, inputTime, planTime, checkTime, baselineTime)
	}
	out := []map[string]any{}
	for _, u := range ups {
		text := releaseText[u.Pkg][u.Version]
		out = append(out, map[string]any{"deployment_id": u.DeploymentID, "ecosystem": u.Pkg.Ecosystem, "package": u.Pkg.Name, "version": text})
	}
	resp := map[string]any{"plan": map[string]any{"day": x.Day, "slots": x.Slots, "upgrades": out}}
	planBytes, err := json.Marshal(resp)
	if err != nil {
		fail(w, 500, "internal_error")
		return
	}
	a.s.Plans[key] = planBytes
	a.s.Highest = x.Day
	writeJSON(w, 201, resp)
}

func (a *app) policyInput(day, slots int) (*policy.Input, map[policy.Pkg]map[policy.Version]string) {
	in := &policy.Input{Day: day, Slots: slots, Deployments: map[string]*policy.Deployment{}, Advisories: map[string]*policy.Advisory{}, Releases: map[policy.Pkg][]policy.Release{}}
	recordByRelease := make(map[string]releaseRecord, len(a.s.ReleaseRecords))
	for _, record := range a.s.ReleaseRecords {
		recordByRelease[record.PackageKey+"\x00"+record.Version] = record
	}
	allTexts := map[policy.Pkg]map[string]bool{}
	add := func(pkg policy.Pkg, s string) {
		if s == "" {
			return
		}
		if allTexts[pkg] == nil {
			allTexts[pkg] = map[string]bool{}
		}
		allTexts[pkg][s] = true
	}
	for key, vs := range a.s.Releases {
		eco, name, ok := splitPackageKey(key)
		if !ok {
			continue
		}
		pkg := policy.Pkg{Ecosystem: eco, Name: name}
		for text := range vs {
			add(pkg, text)
		}
	}
	for _, rel := range a.s.ReleaseRecords {
		eco, _, ok := splitPackageKey(rel.PackageKey)
		if !ok {
			continue
		}
		for _, req := range rel.Requires {
			pkg := policy.Pkg{Ecosystem: eco, Name: req.Package}
			if req.Range.Introduced != nil {
				add(pkg, *req.Range.Introduced)
			}
			if req.Range.Fixed != nil {
				add(pkg, *req.Range.Fixed)
			}
		}
	}
	planViews := a.deploymentViewsAt(day)
	for _, d := range planViews {
		for key, text := range d.Packages {
			eco, name, ok := splitPackageKey(key)
			if ok {
				add(policy.Pkg{Ecosystem: eco, Name: name}, text)
			}
		}
	}
	for id := range a.s.Advisories {
		ad := a.advisoryAt(id, day)
		if ad.WithdrawnDay != nil && *ad.WithdrawnDay <= day {
			continue
		}
		pkg := policy.Pkg{Ecosystem: ecosystemField(ad.Ecosystem), Name: ad.Package}
		for _, rg := range ad.RangeJSON {
			if rg.Introduced != nil {
				add(pkg, *rg.Introduced)
			}
			if rg.Fixed != nil {
				add(pkg, *rg.Fixed)
			}
		}
	}
	ranks := map[policy.Pkg]map[string]policy.Version{}
	textByRank := map[policy.Pkg]map[policy.Version]string{}
	for pkg, set := range allTexts {
		texts := make([]string, 0, len(set))
		for s := range set {
			texts = append(texts, s)
		}
		sort.Slice(texts, func(i, j int) bool {
			c, _ := version.Compare(version.Ecosystem(pkg.Ecosystem), texts[i], texts[j])
			return c < 0
		})
		ranks[pkg] = map[string]policy.Version{}
		textByRank[pkg] = map[policy.Version]string{}
		var rank policy.Version = -1
		prev := ""
		for _, s := range texts {
			if prev == "" {
				rank = 0
			} else {
				c, _ := version.Compare(version.Ecosystem(pkg.Ecosystem), prev, s)
				if c != 0 {
					rank++
				}
			}
			ranks[pkg][s] = rank
			if _, ok := textByRank[pkg][rank]; !ok {
				textByRank[pkg][rank] = s
			}
			prev = s
		}
	}
	for id, d := range planViews {
		pd := &policy.Deployment{ID: id, Criticality: d.Criticality, Packages: map[policy.Pkg]policy.Version{}}
		for _, w := range d.Windows {
			pd.Windows[w] = true
		}
		for key, text := range d.Packages {
			eco, name, ok := splitPackageKey(key)
			if ok {
				pkg := policy.Pkg{Ecosystem: eco, Name: name}
				pd.Packages[pkg] = ranks[pkg][text]
			}
		}
		for _, f := range a.s.Freezes {
			if f.DeploymentID == id && f.From <= day && day <= f.Until {
				pd.Frozen = true
				break
			}
		}
		in.Deployments[id] = pd
	}
	for id := range a.s.Advisories {
		ad := a.advisoryAt(id, day)
		if ad.WithdrawnDay != nil && *ad.WithdrawnDay <= day {
			continue
		}
		pkg := policy.Pkg{Ecosystem: ecosystemField(ad.Ecosystem), Name: ad.Package}
		pa := &policy.Advisory{ID: id, Pkg: pkg, Severity: ad.Severity, Likelihood: ad.Likelihood, PublishedDay: ad.Day, ExploitedDay: ad.Exploited}
		for _, rg := range ad.RangeJSON {
			pr := policy.Range{}
			if rg.Introduced != nil {
				v := ranks[pkg][*rg.Introduced]
				pr.Introduced = &v
			}
			if rg.Fixed != nil {
				v := ranks[pkg][*rg.Fixed]
				pr.Fixed = &v
			}
			pa.Ranges = append(pa.Ranges, pr)
		}
		in.Advisories[id] = pa
	}
	for key, vs := range a.s.Releases {
		eco, name, ok := splitPackageKey(key)
		if !ok {
			continue
		}
		pkg := policy.Pkg{Ecosystem: eco, Name: name}
		for text := range vs {
			rank := ranks[pkg][text]
			release := policy.Release{Version: rank, Yanked: a.s.Yanks[yankedKey(key, text)]}
			if record, ok := recordByRelease[key+"\x00"+text]; ok {
				for _, req := range record.Requires {
					rp := policy.Pkg{Ecosystem: eco, Name: req.Package}
					pr := policy.Range{}
					if req.Range.Introduced != nil {
						v := ranks[rp][*req.Range.Introduced]
						pr.Introduced = &v
					}
					if req.Range.Fixed != nil {
						v := ranks[rp][*req.Range.Fixed]
						pr.Fixed = &v
					}
					release.Requires = append(release.Requires, policy.Requirement{Pkg: rp, Range: pr})
				}
			}
			in.Releases[pkg] = append(in.Releases[pkg], release)
			textByRank[pkg][rank] = text // a plan must echo the released text
		}
	}
	exposureRows := a.exposuresAt(day)
	if day >= a.s.Highest {
		exposureRows = make([]exposure, 0, len(a.s.Exposures))
		for _, e := range a.s.Exposures {
			exposureRows = append(exposureRows, e)
		}
	}
	for _, e := range exposureRows {
		fixBy := e.OpenedDay + severityDelay(a.advisoryAt(e.AdvisoryID, day).Severity)
		in.Exposures = append(in.Exposures, policy.Exposure{DeploymentID: e.DeploymentID, AdvisoryID: e.AdvisoryID, OpenedDay: e.OpenedDay, FixBy: fixBy, AcceptedUntil: a.acceptedUntil(e.DeploymentID, e.AdvisoryID, day)})
	}
	sort.Slice(in.Exposures, func(i, j int) bool {
		if in.Exposures[i].DeploymentID != in.Exposures[j].DeploymentID {
			return in.Exposures[i].DeploymentID < in.Exposures[j].DeploymentID
		}
		return in.Exposures[i].AdvisoryID < in.Exposures[j].AdvisoryID
	})
	return in, textByRank
}

// viaMapFor follows requirement declarations through packages the deployment runs. A range
// need not hold for the edge to identify why the target package is present.
func (a *app) viaMapFor(packages map[string]string, requirementsByPackage map[string][]releaseRecord) map[string][]string {
	keys := make([]string, 0, len(packages))
	for k := range packages {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	via := make(map[string][]string, len(keys))
	for _, k := range keys {
		via[k] = []string{}
	}
	children := make(map[string][]string, len(keys))
	incoming := make(map[string]int, len(keys))
	running := make(map[string]bool, len(keys))
	for _, k := range keys {
		running[k] = true
	}
	for _, source := range keys {
		eco, _, ok := splitPackageKey(source)
		if !ok {
			continue
		}
		for _, rel := range requirementsByPackage[source] {
			if c, err := version.Compare(version.Ecosystem(eco), rel.Version, packages[source]); err != nil || c != 0 {
				continue
			}
			for _, req := range rel.Requires {
				target := packageKey(eco, req.Package)
				if running[target] {
					children[source] = append(children[source], target)
					incoming[target]++
				}
			}
		}
	}
	var roots []string
	for _, k := range keys {
		if incoming[k] == 0 {
			roots = append(roots, k)
		}
	}
	for _, root := range roots {
		visited := map[string]bool{}
		queue := []string{root}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			if visited[cur] {
				continue
			}
			visited[cur] = true
			_, rootName, _ := splitPackageKey(root)
			via[cur] = append(via[cur], rootName)
			queue = append(queue, children[cur]...)
		}
	}
	for _, names := range via {
		sort.Strings(names)
	}
	return via
}

func validPathCursor(s string) bool {
	p := strings.Split(s, "/")
	return len(p) == 2 && validID(p[0]) && validID(p[1])
}
func fingerprint(method, path string, b []byte) string {
	h := sha256.Sum256(append([]byte(method+" "+path+"\n"), b...))
	return hex.EncodeToString(h[:])
}

// canonicalJSON hashes the parsed JSON value: object key order, insignificant
// whitespace and equivalent integer spellings do not change request identity.
func canonicalJSON(body []byte) ([]byte, error) {
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	var value any
	if err := d.Decode(&value); err != nil {
		return nil, err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return nil, errors.New("trailing JSON")
	}
	normalized, err := normalizeJSON(value)
	if err != nil {
		return nil, err
	}
	return json.Marshal(normalized)
}
func normalizeJSON(value any) (any, error) {
	switch v := value.(type) {
	case json.Number:
		n, ok := new(big.Int).SetString(v.String(), 10)
		if !ok {
			return nil, errors.New("non-integer number")
		}
		return json.Number(n.String()), nil
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			x, err := normalizeJSON(item)
			if err != nil {
				return nil, err
			}
			out[i] = x
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			x, err := normalizeJSON(item)
			if err != nil {
				return nil, err
			}
			out[key] = x
		}
		return out, nil
	default:
		return value, nil
	}
}

var _ = fingerprint
var _ = validPathCursor
