package offline

import (
	"crypto"
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"time"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/client"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/filelock"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/device/proof"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/localfile"
)

// maxLogEntries bounds the entries that wait for upload. A full log refuses
// new ones, so no offline login goes unrecorded.
const maxLogEntries = 10000

var (
	// ErrLogFull means that maxLogEntries entries wait for upload.
	ErrLogFull = errors.New("the offline log is full: this computer must reach the tenant first")
	errLog     = errors.New("the offline log is not valid")
)

// Log is the append-only record of offline logins of one computer. Each
// entry is signed by the person's key and has the next sequence number,
// starting at 1. Numbers are never reused, also after an upload, so the
// tenant sees a gap when an entry is missing. Entries leave the log only
// when the tenant accepted them (Accepted).
type Log struct{ dir, issuer, deviceID string }

// NewLog returns the log of one enrolled computer.
func NewLog(dir, issuer, deviceID string) *Log {
	return &Log{dir: dir, issuer: issuer, deviceID: deviceID}
}

type logRecord struct {
	Version  int                   `json:"version"`
	DeviceID string                `json:"device_id"`
	NextSeq  int64                 `json:"next_seq"`
	Entries  []client.OfflineEntry `json:"entries"`
}

func (l *Log) load() (*logRecord, error) {
	raw, err := readOwnerOnly(filepath.Join(l.dir, logFile), maxLogFileBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return &logRecord{Version: 1, DeviceID: l.deviceID, NextSeq: 1}, nil
	}
	if err != nil {
		return nil, err
	}
	var r logRecord
	if err := decodeStrict(raw, &r); err != nil || r.Version != 1 || r.DeviceID != l.deviceID || r.NextSeq < 1 {
		return nil, errLog
	}
	last := int64(0)
	for _, e := range r.Entries {
		if e.Seq <= last || e.Seq >= r.NextSeq {
			return nil, errLog
		}
		last = e.Seq
	}
	return &r, nil
}

func (l *Log) update(f func(*logRecord) error) error {
	return filelock.With(filepath.Join(l.dir, lockFile), func() error {
		r, err := l.load()
		if err != nil {
			return err
		}
		if err := f(r); err != nil {
			return err
		}
		raw, err := json.Marshal(r)
		if err != nil {
			return err
		}
		return localfile.WriteOwnerOnly(filepath.Join(l.dir, logFile), raw)
	})
}

// Append signs and stores one entry and returns its sequence number.
func (l *Log) Append(userKey crypto.Signer, userKeyID string, event proof.Event, at time.Time) (int64, error) {
	if userKeyID == "" {
		return 0, errors.New("offline: user key id is required")
	}
	var seq int64
	err := l.update(func(r *logRecord) error {
		if len(r.Entries) >= maxLogEntries {
			return ErrLogFull
		}
		seq = r.NextSeq
		jws, err := proof.UserOffline(userKey, l.issuer, l.deviceID, seq, event, at)
		if err != nil {
			return err
		}
		r.Entries = append(r.Entries, client.OfflineEntry{Seq: seq, UserKeyID: userKeyID, Event: event, At: at.Unix(), Assertion: jws})
		r.NextSeq++
		return nil
	})
	if err != nil {
		return 0, err
	}
	return seq, nil
}

// Batch returns the oldest entries that fit in one upload: at most
// proof.MaxOfflineEntries, and a request body of at most
// proof.MaxBodyBytes. It is empty when nothing waits.
func (l *Log) Batch() ([]client.OfflineEntry, error) {
	r, err := l.load()
	if err != nil {
		return nil, err
	}
	batch := r.Entries[:min(len(r.Entries), proof.MaxOfflineEntries)]
	for len(batch) > 0 {
		body, err := client.OfflineLogBody(batch)
		if err != nil {
			return nil, err
		}
		if len(body) <= proof.MaxBodyBytes {
			return batch, nil
		}
		// Proportional first guess, always at least one entry fewer.
		batch = batch[:min(len(batch)-1, len(batch)*proof.MaxBodyBytes/len(body))]
	}
	if len(r.Entries) > 0 {
		return nil, client.ErrTooLarge
	}
	return nil, nil
}

// Accepted removes the first n entries of a batch the tenant accepted.
func (l *Log) Accepted(batch []client.OfflineEntry, n int) error {
	if n < 0 || n > len(batch) {
		return errors.New("offline: more entries accepted than sent")
	}
	if n == 0 {
		return nil
	}
	last := batch[n-1].Seq
	return l.update(func(r *logRecord) error {
		i := 0
		for i < len(r.Entries) && r.Entries[i].Seq <= last {
			i++
		}
		r.Entries = r.Entries[i:]
		return nil
	})
}
