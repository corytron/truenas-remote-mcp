package session

import (
	"encoding/binary"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"
)

var bSessions = []byte("sessions")

// BoltStore keeps the live session IDs in a bbolt bucket (shared database).
type BoltStore struct{ db *bolt.DB }

// NewBoltStore returns a Store on db, creating its bucket.
func NewBoltStore(db *bolt.DB) (*BoltStore, error) {
	err := db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(bSessions)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &BoltStore{db: db}, nil
}

func enc(t time.Time) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(t.Unix()))
	return b[:]
}

// Put stores id until exp and drops expired entries.
func (s *BoltStore) Put(id string, exp, now time.Time) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bSessions)
		cut := now.Unix() - 3600
		c := b.Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			if len(v) == 8 && int64(binary.BigEndian.Uint64(v)) < cut {
				if err := c.Delete(); err != nil {
					return err
				}
			}
		}
		return b.Put([]byte(id), enc(exp))
	})
}

// Has reports whether id exists and has not expired at now.
func (s *BoltStore) Has(id string, now time.Time) (ok bool, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(bSessions).Get([]byte(id))
		ok = len(v) == 8 && now.Unix() < int64(binary.BigEndian.Uint64(v))
		return nil
	})
	return
}

// Delete removes id.
func (s *BoltStore) Delete(id string) error {
	return s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bSessions).Delete([]byte(id)) })
}

// DeleteAll removes every session.
func (s *BoltStore) DeleteAll() error {
	return s.db.Update(func(tx *bolt.Tx) error {
		if err := tx.DeleteBucket(bSessions); err != nil {
			return err
		}
		_, err := tx.CreateBucket(bSessions)
		return err
	})
}

// MemStore is an in-memory Store for tests.
type MemStore struct {
	mu sync.Mutex
	m  map[string]time.Time
}

// NewMemStore returns an empty MemStore.
func NewMemStore() *MemStore { return &MemStore{m: map[string]time.Time{}} }

func (s *MemStore) Put(id string, exp, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[id] = exp
	return nil
}

func (s *MemStore) Has(id string, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.m[id]
	return ok && now.Before(exp), nil
}

func (s *MemStore) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, id)
	return nil
}

func (s *MemStore) DeleteAll() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m = map[string]time.Time{}
	return nil
}
