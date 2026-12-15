package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	walMaxRecord              = 64 << 20
	defaultSnapshotOps        = 8_192
	defaultSnapshotSize       = 3 << 20
	defaultCompactMinInterval = 20 * time.Second
	groupDelay                = 2 * time.Millisecond
	groupMax                  = 64
)

var walTable = crc32.MakeTable(crc32.Castagnoli)

type writeJob struct {
	method string
	target string
	header http.Header
	body   []byte
	done   chan *capture
}

type walRequest struct {
	Method string      `json:"method"`
	Target string      `json:"target"`
	Header http.Header `json:"header"`
	Body   []byte      `json:"body"`
}
type walResponse struct {
	Status int         `json:"status"`
	Header http.Header `json:"header"`
	Body   []byte      `json:"body"`
}
type walRecord struct {
	Sequence uint64      `json:"sequence"`
	Request  walRequest  `json:"request"`
	Response walResponse `json:"response"`
}
type snapshotEnvelope struct {
	Format   int             `json:"format"`
	Sequence uint64          `json:"sequence"`
	State    json.RawMessage `json:"state"`
}

func openApp(dir string) (*app, error) {
	startupStarted := time.Now()
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	compactBytes, compactOps, compactMinInterval, err := compactionThresholds()
	if err != nil {
		return nil, err
	}
	a := &app{s: emptyState(), file: filepath.Join(dir, "state.json"), writes: make(chan *writeJob, 512), stop: make(chan struct{}), stopped: make(chan struct{}), compactBytes: compactBytes, compactOps: compactOps, compactMinInterval: compactMinInterval, compactRequests: make(chan struct{}, 1), compactStop: make(chan struct{}), compactDone: make(chan struct{})}
	if err := a.loadSnapshot(); err != nil {
		return nil, err
	}
	indexStarted := time.Now()
	a.rebuildHistoryIndexes()
	if os.Getenv("WRITE_TIMING") == "1" {
		log.Printf("startup phase=history_index_rebuild duration=%s", time.Since(indexStarted))
	}
	walPath := a.file + ".wal"
	f, err := os.OpenFile(walPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	a.wal = f
	if err = a.replayWAL(); err != nil {
		_ = f.Close()
		return nil, err
	}
	if _, err = f.Seek(0, io.SeekEnd); err != nil {
		_ = f.Close()
		return nil, err
	}
	// Persist the newly-created log directory entry before serving requests.
	d, err := os.Open(dir)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	err = d.Sync()
	_ = d.Close()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	go a.writeLoop()
	go a.compactionLoop()
	if a.compactionNeeded() {
		a.scheduleCompaction()
	}
	if os.Getenv("WRITE_TIMING") == "1" {
		log.Printf("startup phase=open_app_ready duration=%s", time.Since(startupStarted))
	}
	return a, nil
}

func compactionThresholds() (int64, uint64, time.Duration, error) {
	bytesLimit := int64(defaultSnapshotSize)
	if value, ok := os.LookupEnv("WAL_COMPACT_BYTES"); ok {
		parsed, err := strconv.ParseInt(value, 10, 64)
		if err != nil || parsed < 1 {
			return 0, 0, 0, fmt.Errorf("invalid WAL_COMPACT_BYTES %q: must be a positive byte count", value)
		}
		bytesLimit = parsed
	}
	opsLimit := uint64(defaultSnapshotOps)
	if value, ok := os.LookupEnv("WAL_COMPACT_OPS"); ok {
		parsed, err := strconv.ParseUint(value, 10, 64)
		if err != nil || parsed < 1 {
			return 0, 0, 0, fmt.Errorf("invalid WAL_COMPACT_OPS %q: must be a positive record count", value)
		}
		opsLimit = parsed
	}
	minInterval := defaultCompactMinInterval
	if value, ok := os.LookupEnv("WAL_COMPACT_MIN_INTERVAL"); ok {
		parsed, err := time.ParseDuration(value)
		if err != nil || parsed < 0 {
			return 0, 0, 0, fmt.Errorf("invalid WAL_COMPACT_MIN_INTERVAL %q: must be a non-negative duration", value)
		}
		minInterval = parsed
	}
	return bytesLimit, opsLimit, minInterval, nil
}

func (a *app) loadSnapshot() error {
	started := time.Now()
	var readTime time.Duration
	var snapshotBytes int
	defer func() {
		if os.Getenv("WRITE_TIMING") == "1" {
			log.Printf("startup phase=snapshot_load read=%s decode_validate=%s bytes=%d", readTime, time.Since(started)-readTime, snapshotBytes)
		}
	}()
	readStarted := time.Now()
	b, err := os.ReadFile(a.file)
	readTime = time.Since(readStarted)
	snapshotBytes = len(b)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var env snapshotEnvelope
	if err = json.Unmarshal(b, &env); err != nil {
		return err
	}
	if len(env.State) > 0 {
		if env.Format != 1 {
			return fmt.Errorf("invalid snapshot envelope format %d", env.Format)
		}
		if err = json.Unmarshal(env.State, &a.s); err != nil {
			return err
		}
		a.seq = env.Sequence
		a.snapshotSeq = env.Sequence
	} else if err = json.Unmarshal(b, &a.s); err != nil { // legacy direct state snapshot
		return err
	}
	a.s = a.s.withDefaults()
	if !validState(&a.s) {
		return errors.New("invalid state snapshot")
	}
	return nil
}

func (a *app) replayWAL() error {
	wasRecovering := a.recoveringWAL
	a.recoveringWAL = true
	defer func() { a.recoveringWAL = wasRecovering }()
	if _, err := a.wal.Seek(0, io.SeekStart); err != nil {
		return err
	}
	var offset int64
	profile := os.Getenv("WRITE_TIMING") == "1" || os.Getenv("REPLAY_TIMING") == "1"
	started := time.Now()
	var records uint64
	var decodeTime, executeTime time.Duration
	header := make([]byte, 8)
	for {
		frameStart := offset
		n, err := io.ReadFull(a.wal, header)
		if err == io.EOF {
			break
		}
		if err == io.ErrUnexpectedEOF || err == io.EOF && n > 0 {
			if err = a.truncateTail(frameStart); err != nil {
				return err
			}
			break
		}
		if err != nil {
			return err
		}
		size := binary.BigEndian.Uint32(header[:4])
		wantCRC := binary.BigEndian.Uint32(header[4:])
		if size == 0 || size > walMaxRecord {
			return fmt.Errorf("invalid WAL record length at %d", frameStart)
		}
		payload := make([]byte, size)
		if _, err = io.ReadFull(a.wal, payload); err == io.ErrUnexpectedEOF || err == io.EOF {
			if err = a.truncateTail(frameStart); err != nil {
				return err
			}
			break
		} else if err != nil {
			return err
		}
		if crc32.Checksum(payload, walTable) != wantCRC {
			return fmt.Errorf("WAL checksum mismatch at %d", frameStart)
		}
		var rec walRecord
		decodeStarted := time.Now()
		if err = json.Unmarshal(payload, &rec); err != nil {
			return fmt.Errorf("invalid WAL record at %d: %w", frameStart, err)
		}
		decodeTime += time.Since(decodeStarted)
		offset = frameStart + int64(8+size)
		if rec.Sequence <= a.seq {
			continue
		}
		if rec.Sequence != a.seq+1 {
			return fmt.Errorf("WAL sequence gap: got %d after %d", rec.Sequence, a.seq)
		}
		executeStarted := time.Now()
		got, err := a.execute(rec.Request)
		executeTime += time.Since(executeStarted)
		records++
		if err != nil {
			return err
		}
		if got.status != rec.Response.Status || !bytes.Equal(got.body.Bytes(), rec.Response.Body) {
			return fmt.Errorf("WAL response mismatch at sequence %d", rec.Sequence)
		}
		a.seq = rec.Sequence
	}
	if _, err := a.wal.Seek(0, io.SeekEnd); err != nil {
		return err
	}
	if !wasRecovering {
		// Route handlers keep the mutable application state and exposure history
		// exact, but defer request-only indexes and memo maintenance while replaying.
		// Rebuild the day bitmap once after the complete log has been applied.
		a.rebuildExposurePairDayIndex()
		a.clearAsOfMemo()
		a.invalidateSummaryCache()
	}
	if profile {
		log.Printf("startup phase=wal_tail_replay records=%d bytes=%d decode=%s route=%s duration=%s", records, offset, decodeTime, executeTime, time.Since(started))
	}
	return nil
}

func (a *app) truncateTail(offset int64) error {
	if err := a.wal.Truncate(offset); err != nil {
		return err
	}
	if err := a.wal.Sync(); err != nil {
		return err
	}
	_, err := a.wal.Seek(0, io.SeekEnd)
	return err
}

func (a *app) execute(req walRequest) (*capture, error) {
	u, err := url.ParseRequestURI(req.Target)
	if err != nil {
		return nil, err
	}
	r := &http.Request{Method: req.Method, URL: u, Header: req.Header.Clone(), Body: io.NopCloser(bytes.NewReader(req.Body)), ContentLength: int64(len(req.Body))}
	cw := &capture{h: make(http.Header)}
	a.route(cw, r)
	if cw.status == 0 {
		cw.status = http.StatusOK
	}
	return cw, nil
}

func (a *app) writeLoop() {
	defer close(a.stopped)
	for {
		select {
		case first := <-a.writes:
			batch := []*writeJob{first}
			timer := time.NewTimer(groupDelay)
		collect:
			for len(batch) < groupMax {
				select {
				case j := <-a.writes:
					batch = append(batch, j)
				case <-timer.C:
					break collect
				case <-a.stop:
					break collect
				}
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			a.processBatch(batch)
		case <-a.stop:
			for {
				select {
				case j := <-a.writes:
					a.processBatch([]*writeJob{j})
				default:
					return
				}
			}
		}
	}
}

func (a *app) processBatch(batch []*writeJob) {
	a.mu.Lock()
	defer a.mu.Unlock()
	profile := os.Getenv("WRITE_TIMING") == "1"
	startSeq := a.seq
	startOffset, err := a.wal.Seek(0, io.SeekEnd)
	if err != nil {
		for _, j := range batch {
			j.done <- errorCapture()
		}
		return
	}
	responses := make([]*capture, len(batch))
	frames := make([][]byte, len(batch))
	for i, j := range batch {
		executeStarted := time.Now()
		resp, e := a.execute(walRequest{Method: j.method, Target: j.target, Header: j.header, Body: j.body})
		if profile && strings.Contains(j.target, "/scans") {
			log.Printf("write timing route=%s execute=%s", j.target, time.Since(executeStarted))
		}
		if e != nil {
			err = e
			break
		}
		responses[i] = resp
		seq := startSeq + uint64(i) + 1
		rec := walRecord{Sequence: seq, Request: walRequest{Method: j.method, Target: j.target, Header: j.header, Body: j.body}, Response: walResponse{Status: resp.status, Header: resp.h, Body: append([]byte(nil), resp.body.Bytes()...)}}
		marshalStarted := time.Now()
		payload, e := json.Marshal(rec)
		if profile && strings.Contains(j.target, "/scans") {
			log.Printf("write timing route=%s wal_marshal=%s", j.target, time.Since(marshalStarted))
		}
		if e != nil {
			err = e
			break
		}
		if len(payload) > walMaxRecord {
			err = errors.New("WAL record too large")
			break
		}
		frame := make([]byte, 8+len(payload))
		binary.BigEndian.PutUint32(frame[:4], uint32(len(payload)))
		binary.BigEndian.PutUint32(frame[4:8], crc32.Checksum(payload, walTable))
		copy(frame[8:], payload)
		frames[i] = frame
	}
	walStarted := time.Now()
	if err == nil {
		for _, frame := range frames {
			if _, err = a.wal.Write(frame); err != nil {
				break
			}
		}
	}
	if err == nil {
		err = a.wal.Sync()
	}
	walDuration := time.Since(walStarted)
	if profile && walDuration > 25*time.Millisecond {
		log.Printf("write timing batch=%d wal_write_sync=%s", len(batch), walDuration)
	}
	if err != nil {
		if restoreErr := a.restoreAfterFailedAppend(startOffset, startSeq); restoreErr != nil {
			log.Printf("fatal WAL recovery failure after append error: %v (append error: %v)", restoreErr, err)
		}
		for _, j := range batch {
			j.done <- errorCapture()
		}
		return
	}
	a.seq = startSeq + uint64(len(batch))
	a.invalidateSummaryCache()
	if a.compactionNeededLocked() {
		a.scheduleCompaction()
	}
	for i, j := range batch {
		j.done <- responses[i]
	}
}

func (a *app) compactionNeededLocked() bool {
	if a.compactOps > 0 && a.seq >= a.snapshotSeq && a.seq-a.snapshotSeq >= a.compactOps {
		return true
	}
	if a.compactBytes > 0 {
		if st, err := a.wal.Stat(); err == nil && st.Size() >= a.compactBytes {
			return true
		}
	}
	return false
}

func (a *app) compactionNeeded() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.compactionNeededLocked()
}

func (a *app) scheduleCompaction() {
	select {
	case a.compactRequests <- struct{}{}:
	default:
	}
}

func (a *app) compactionLoop() {
	defer close(a.compactDone)
	var lastCompaction time.Time
	for {
		select {
		case <-a.compactStop:
			return
		case <-a.compactRequests:
		}
		for a.compactionNeeded() {
			if !lastCompaction.IsZero() && a.compactMinInterval > 0 {
				wait := a.compactMinInterval - time.Since(lastCompaction)
				if wait > 0 {
					timer := time.NewTimer(wait)
					select {
					case <-a.compactStop:
						if !timer.Stop() {
							<-timer.C
						}
						return
					case <-timer.C:
					}
				}
			}
			// Let already queued writes drain before copying the immutable snapshot.
			// GET handlers share RLock; serialization and disk I/O occur after the
			// consistent state copy has released it.
			if len(a.writes) != 0 {
				timer := time.NewTimer(25 * time.Millisecond)
				select {
				case <-a.compactStop:
					if !timer.Stop() {
						<-timer.C
					}
					return
				case <-timer.C:
				}
				continue
			}
			started := time.Now()
			runtime.Gosched()
			if err := a.compactSnapshotWAL(); err != nil {
				log.Printf("background compaction deferred: %v", err)
				break
			}
			lastCompaction = time.Now()
			if os.Getenv("WRITE_TIMING") == "1" {
				log.Printf("snapshot timing trigger=background duration=%s", time.Since(started))
			}
		}
	}
}

// compactSnapshotWAL writes a durable snapshot of one committed sequence while
// requests continue. It then atomically replaces the WAL with the suffix after
// that sequence; a crash before replacement leaves the old log, which replay
// safely skips through the snapshot sequence.
func (a *app) compactSnapshotWAL() error {
	a.mu.RLock()
	copyStarted := time.Now()
	sequence := a.seq
	state := cloneStoredState(a.s)
	state.ExposureHistory = cloneExposures(a.exposureHistoryRows())
	walOffset, err := a.wal.Seek(0, io.SeekEnd)
	copyLockTime := time.Since(copyStarted)
	a.mu.RUnlock()
	if err != nil {
		return err
	}
	if os.Getenv("WRITE_TIMING") == "1" {
		log.Printf("snapshot timing phase=immutable_copy lock_hold=%s", copyLockTime)
	}
	// Serialization and disk I/O happen after releasing the application lock;
	// the deep copy above is the immutable view for this WAL position.
	stateBytes, err := json.Marshal(state)
	if err != nil {
		return err
	}
	data, err := json.Marshal(snapshotEnvelope{Format: 1, Sequence: sequence, State: stateBytes})
	if err != nil {
		return err
	}
	tmpSnapshot := a.file + ".tmp"
	f, err := os.OpenFile(tmpSnapshot, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(tmpSnapshot)
		return err
	}
	if err = os.Rename(tmpSnapshot, a.file); err != nil {
		return err
	}
	if err = syncDirectory(filepath.Dir(a.file)); err != nil {
		return err
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	walPath := a.file + ".wal"
	tail := make([]byte, 0)
	if walOffset > 0 {
		tail = make([]byte, 0)
		reader := io.NewSectionReader(a.wal, walOffset, int64(^uint64(0)>>1))
		tail, err = io.ReadAll(reader)
		if err != nil {
			return err
		}
	}
	tmpWAL := walPath + ".compact.tmp"
	newFile, err := os.OpenFile(tmpWAL, os.O_CREATE|os.O_TRUNC|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	if len(tail) > 0 {
		if _, err = newFile.Write(tail); err == nil {
			err = newFile.Sync()
		}
	} else {
		err = newFile.Sync()
	}
	if err != nil {
		_ = newFile.Close()
		_ = os.Remove(tmpWAL)
		return err
	}
	if _, err = newFile.Seek(0, io.SeekEnd); err != nil {
		_ = newFile.Close()
		_ = os.Remove(tmpWAL)
		return err
	}
	if err = os.Rename(tmpWAL, walPath); err != nil {
		_ = newFile.Close()
		return err
	}
	old := a.wal
	a.wal = newFile
	a.snapshotSeq = sequence
	dirErr := syncDirectory(filepath.Dir(walPath))
	closeWALErr := old.Close()
	if dirErr != nil {
		return dirErr
	}
	return closeWALErr
}

func cloneStoredState(src storedState) storedState {
	dst := src
	dst.Teams = cloneMap(src.Teams)
	dst.Tokens = cloneMap(src.Tokens)
	dst.Ever = cloneMap(src.Ever)
	dst.Deployments = make(map[string]*deployment, len(src.Deployments))
	for id, original := range src.Deployments {
		copy := *original
		copy.Windows = cloneSlice(original.Windows)
		copy.Packages = cloneMap(original.Packages)
		copy.LastScan = cloneIntPointer(original.LastScan)
		dst.Deployments[id] = &copy
	}
	dst.InitialDeployments = make(map[string]deploymentSnapshot, len(src.InitialDeployments))
	for id, original := range src.InitialDeployments {
		copy := original
		copy.Windows = cloneSlice(original.Windows)
		dst.InitialDeployments[id] = copy
	}
	dst.Releases = make(map[string]map[string]int, len(src.Releases))
	for pkg, versions := range src.Releases {
		dst.Releases[pkg] = cloneMap(versions)
	}
	dst.ReleaseRecords = cloneSlice(src.ReleaseRecords)
	for i := range dst.ReleaseRecords {
		dst.ReleaseRecords[i].Requires = cloneSlice(src.ReleaseRecords[i].Requires)
		for j := range dst.ReleaseRecords[i].Requires {
			dst.ReleaseRecords[i].Requires[j].Range.Introduced = cloneStringPointer(src.ReleaseRecords[i].Requires[j].Range.Introduced)
			dst.ReleaseRecords[i].Requires[j].Range.Fixed = cloneStringPointer(src.ReleaseRecords[i].Requires[j].Range.Fixed)
		}
	}
	dst.Yanks = cloneMap(src.Yanks)
	dst.Freezes = cloneSlice(src.Freezes)
	dst.Advisories = make(map[string]*advisory, len(src.Advisories))
	for id, original := range src.Advisories {
		copy := *original
		copy.RangeJSON = cloneRangeJSONs(original.RangeJSON)
		copy.InitialRanges = cloneRangeJSONs(original.InitialRanges)
		copy.Exploited = cloneIntPointer(original.Exploited)
		copy.AmendedDay = cloneIntPointer(original.AmendedDay)
		copy.WithdrawnDay = cloneIntPointer(original.WithdrawnDay)
		copy.Amendments = append([]amendmentRecord(nil), original.Amendments...)
		for i := range copy.Amendments {
			copy.Amendments[i].Ranges = cloneRangeJSONs(original.Amendments[i].Ranges)
			copy.Amendments[i].Severity = cloneIntPointer(original.Amendments[i].Severity)
		}
		dst.Advisories[id] = &copy
	}
	dst.Exposures = make(map[string]exposure, len(src.Exposures))
	for key, row := range src.Exposures {
		dst.Exposures[key] = cloneExposure(row)
	}
	dst.ExposureHistory = cloneExposures(src.ExposureHistory)
	dst.Scans = cloneSlice(src.Scans)
	for i := range dst.Scans {
		dst.Scans[i].Packages = cloneMap(src.Scans[i].Packages)
	}
	dst.Changes = cloneSlice(src.Changes)
	for i := range dst.Changes {
		dst.Changes[i].Criticality = cloneIntPointer(src.Changes[i].Criticality)
		if src.Changes[i].Windows != nil {
			windows := cloneSlice(*src.Changes[i].Windows)
			dst.Changes[i].Windows = &windows
		}
	}
	dst.Plans = make(map[string]json.RawMessage, len(src.Plans))
	for day, plan := range src.Plans {
		dst.Plans[day] = cloneSlice(plan)
	}
	dst.Idempotency = make(map[string]idemRecord, len(src.Idempotency))
	for key, original := range src.Idempotency {
		copy := original
		copy.Body = cloneSlice(original.Body)
		dst.Idempotency[key] = copy
	}
	dst.Acceptances = cloneSlice(src.Acceptances)
	dst.KnownEvents = cloneSlice(src.KnownEvents)
	return dst
}

func cloneSlice[T any](src []T) []T {
	if src == nil {
		return nil
	}
	dst := make([]T, len(src))
	copy(dst, src)
	return dst
}

func cloneMap[K comparable, V any](src map[K]V) map[K]V {
	if src == nil {
		return nil
	}
	dst := make(map[K]V, len(src))
	for key, value := range src {
		dst[key] = value
	}
	return dst
}

func cloneIntPointer(value *int) *int {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func cloneStringPointer(value *string) *string {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func cloneRangeJSONs(values []rangeJSON) []rangeJSON {
	copy := cloneSlice(values)
	for i := range copy {
		copy[i].Introduced = cloneStringPointer(values[i].Introduced)
		copy[i].Fixed = cloneStringPointer(values[i].Fixed)
	}
	return copy
}

func cloneExposure(value exposure) exposure {
	value.ClosedDay = cloneIntPointer(value.ClosedDay)
	value.AcceptedUntil = cloneIntPointer(value.AcceptedUntil)
	return value
}

func cloneExposures(values []exposure) []exposure {
	copy := cloneSlice(values)
	for i := range copy {
		copy[i] = cloneExposure(values[i])
	}
	return copy
}

func syncDirectory(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	err = d.Sync()
	closeErr := d.Close()
	if err == nil {
		err = closeErr
	}
	return err
}

func (a *app) restoreAfterFailedAppend(offset int64, sequence uint64) error {
	if err := a.wal.Truncate(offset); err != nil {
		return err
	}
	if err := a.wal.Sync(); err != nil {
		return err
	}
	if _, err := a.wal.Seek(0, io.SeekStart); err != nil {
		return err
	}
	a.s = emptyState()
	a.seq = 0
	if err := a.loadSnapshot(); err != nil {
		return err
	}
	a.rebuildHistoryIndexes()
	if err := a.replayWAL(); err != nil {
		return err
	}
	if a.seq != sequence {
		return fmt.Errorf("restored sequence %d, expected %d", a.seq, sequence)
	}
	_, err := a.wal.Seek(0, io.SeekEnd)
	return err
}

func errorCapture() *capture {
	c := &capture{h: make(http.Header)}
	writeError(c, 500, "internal_error", "persistence failure")
	return c
}

func (a *app) snapshotAndTruncate() error {
	persisted := a.s
	persisted.ExposureHistory = a.exposureHistoryRows()
	state, err := json.Marshal(persisted)
	if err != nil {
		return err
	}
	b, err := json.Marshal(snapshotEnvelope{Format: 1, Sequence: a.seq, State: state})
	if err != nil {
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
		_ = os.Remove(tmp)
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
	if err != nil {
		return err
	}
	if err = a.wal.Truncate(0); err != nil {
		return err
	}
	if _, err = a.wal.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err = a.wal.Sync(); err != nil {
		return err
	}
	_, err = a.wal.Seek(0, io.SeekEnd)
	if err == nil {
		a.snapshotSeq = a.seq
	}
	return err
}

func (a *app) close() error {
	if a.compactStop != nil {
		close(a.compactStop)
		<-a.compactDone
	}
	close(a.stop)
	<-a.stopped
	return a.wal.Close()
}
