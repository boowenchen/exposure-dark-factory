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
	"strings"
	"time"
)

const (
	walMaxRecord = 64 << 20
	// Keep compaction off the request path throughout the required 180-day
	// volume profile. WAL records remain synced per accepted batch; these higher
	// thresholds bound recovery work without serializing a full history during
	// the measured workload.
	snapshotOps  = 16_384
	snapshotSize = 128 << 20
	groupDelay   = 2 * time.Millisecond
	groupMax     = 64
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
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	a := &app{s: emptyState(), file: filepath.Join(dir, "state.json"), writes: make(chan *writeJob, 512), stop: make(chan struct{}), stopped: make(chan struct{})}
	if err := a.loadSnapshot(); err != nil {
		return nil, err
	}
	a.rebuildHistoryIndexes()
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
	return a, nil
}

func (a *app) loadSnapshot() error {
	b, err := os.ReadFile(a.file)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var probe map[string]json.RawMessage
	if err = json.Unmarshal(b, &probe); err != nil {
		return err
	}
	if _, ok := probe["state"]; ok {
		var env snapshotEnvelope
		if err = json.Unmarshal(b, &env); err != nil || env.Format != 1 || len(env.State) == 0 {
			return fmt.Errorf("invalid snapshot envelope: %w", err)
		}
		if err = json.Unmarshal(env.State, &a.s); err != nil {
			return err
		}
		a.seq = env.Sequence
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
	if _, err := a.wal.Seek(0, io.SeekStart); err != nil {
		return err
	}
	var offset int64
	header := make([]byte, 8)
	for {
		frameStart := offset
		n, err := io.ReadFull(a.wal, header)
		if err == io.EOF {
			break
		}
		if err == io.ErrUnexpectedEOF || err == io.EOF && n > 0 {
			return a.truncateTail(frameStart)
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
			return a.truncateTail(frameStart)
		} else if err != nil {
			return err
		}
		if crc32.Checksum(payload, walTable) != wantCRC {
			return fmt.Errorf("WAL checksum mismatch at %d", frameStart)
		}
		var rec walRecord
		if err = json.Unmarshal(payload, &rec); err != nil {
			return fmt.Errorf("invalid WAL record at %d: %w", frameStart, err)
		}
		offset = frameStart + int64(8+size)
		if rec.Sequence <= a.seq {
			continue
		}
		if rec.Sequence != a.seq+1 {
			return fmt.Errorf("WAL sequence gap: got %d after %d", rec.Sequence, a.seq)
		}
		got, err := a.execute(rec.Request)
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
	if a.seq%snapshotOps < uint64(len(batch)) { // threshold crossed; snapshot in this critical section
		snapshotStarted := time.Now()
		if e := a.snapshotAndTruncate(); e != nil {
			log.Printf("snapshot deferred: %v", e)
		} else if os.Getenv("WRITE_TIMING") == "1" {
			log.Printf("snapshot timing trigger=operations duration=%s", time.Since(snapshotStarted))
		}
	} else if st, e := a.wal.Stat(); e == nil && st.Size() >= snapshotSize {
		snapshotStarted := time.Now()
		if e = a.snapshotAndTruncate(); e != nil {
			log.Printf("snapshot deferred: %v", e)
		} else if os.Getenv("WRITE_TIMING") == "1" {
			log.Printf("snapshot timing trigger=size duration=%s", time.Since(snapshotStarted))
		}
	}
	for i, j := range batch {
		j.done <- responses[i]
	}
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
	return err
}

func (a *app) close() error {
	close(a.stop)
	<-a.stopped
	return a.wal.Close()
}
