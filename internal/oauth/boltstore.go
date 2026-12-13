package oauth

import (
	"encoding/json"
	"time"

	bolt "go.etcd.io/bbolt"
)

var (
	bCodes    = []byte("codes")
	bAccess   = []byte("access")
	bRefresh  = []byte("refresh")
	bFamilies = []byte("families")
)

// BoltStore is the persistent Store, backed by a bbolt file.
type BoltStore struct{ db *bolt.DB }

// OpenBoltStore opens (creating if needed) the bbolt file at path, mode 0600.
func OpenBoltStore(path string) (*BoltStore, error) {
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{bCodes, bAccess, bRefresh, bFamilies} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return &BoltStore{db: db}, nil
}

// DB returns the underlying bbolt handle so that sibling packages (passkey
// credentials, owner sessions) share the one file. Callers must not close it.
func (s *BoltStore) DB() *bolt.DB { return s.db }

func put(tx *bolt.Tx, bucket []byte, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return tx.Bucket(bucket).Put([]byte(key), b)
}

func get(tx *bolt.Tx, bucket []byte, key string, v any) (bool, error) {
	b := tx.Bucket(bucket).Get([]byte(key))
	if b == nil {
		return false, nil
	}
	return true, json.Unmarshal(b, v)
}

func (s *BoltStore) PutCode(c CodeRecord) error {
	return s.db.Update(func(tx *bolt.Tx) error { return put(tx, bCodes, c.Hash, c) })
}

func (s *BoltStore) TakeCode(hash string) (rec CodeRecord, found, reused bool, err error) {
	err = s.db.Update(func(tx *bolt.Tx) error {
		ok, err := get(tx, bCodes, hash, &rec)
		if err != nil || !ok {
			return err
		}
		found, reused = true, rec.Used
		rec.Used = true
		if reused {
			rec.Revoked = true
			if _, err := revokeTx(tx, rec.FamilyID); err != nil {
				return err
			}
		}
		return put(tx, bCodes, hash, rec)
	})
	return
}

func (s *BoltStore) PutGrant(codeHash string, f Family, r RefreshRecord, a AccessRecord) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		var c CodeRecord
		if ok, err := get(tx, bCodes, codeHash, &c); err != nil {
			return err
		} else if ok && c.Revoked {
			return ErrCodeRevoked
		}
		if err := put(tx, bFamilies, f.ID, f); err != nil {
			return err
		}
		if err := put(tx, bRefresh, r.Hash, r); err != nil {
			return err
		}
		return put(tx, bAccess, a.Hash, a)
	})
}

func (s *BoltStore) GetRefresh(hash string) (r RefreshRecord, ok bool, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		ok, err = get(tx, bRefresh, hash, &r)
		return err
	})
	return
}

func revokeTx(tx *bolt.Tx, id string) (bool, error) {
	existed := tx.Bucket(bFamilies).Get([]byte(id)) != nil
	if err := tx.Bucket(bFamilies).Delete([]byte(id)); err != nil {
		return false, err
	}
	for _, name := range [][]byte{bRefresh, bAccess} {
		bk := tx.Bucket(name)
		var del [][]byte
		err := bk.ForEach(func(k, v []byte) error {
			var rec struct{ FamilyID string }
			if err := json.Unmarshal(v, &rec); err != nil {
				return err
			}
			if rec.FamilyID == id {
				del = append(del, append([]byte(nil), k...))
			}
			return nil
		})
		if err != nil {
			return false, err
		}
		for _, k := range del {
			if err := bk.Delete(k); err != nil {
				return false, err
			}
		}
	}
	return existed, nil
}

func (s *BoltStore) RotateRefresh(oldHash string, next RefreshRecord, acc AccessRecord, now time.Time, ip string, grace time.Duration) (res RotateResult, err error) {
	err = s.db.Update(func(tx *bolt.Tx) error {
		var old RefreshRecord
		ok, err := get(tx, bRefresh, oldHash, &old)
		if err != nil {
			return err
		}
		if !ok {
			res = RotateUnknown
			return nil
		}
		if old.Used && (grace <= 0 || now.Sub(old.UsedAt) > grace) { // no grace: any reuse revokes, whatever the clock (#50)
			res = RotateReuse
			_, err := revokeTx(tx, old.FamilyID)
			return err
		}
		var f Family
		if ok, err := get(tx, bFamilies, old.FamilyID, &f); err != nil {
			return err
		} else if !ok {
			res = RotateUnknown
			return nil
		}
		if !old.Used {
			old.Used, old.UsedAt = true, now
		}
		f.LastUsed, f.LastIP = now, ip
		for _, fn := range []func() error{
			func() error { return put(tx, bRefresh, oldHash, old) },
			func() error { return put(tx, bRefresh, next.Hash, next) },
			func() error { return put(tx, bAccess, acc.Hash, acc) },
			func() error { return put(tx, bFamilies, f.ID, f) },
		} {
			if err := fn(); err != nil {
				return err
			}
		}
		res = RotateOK
		return nil
	})
	return
}

func (s *BoltStore) GetAccess(hash string) (a AccessRecord, ok bool, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		ok, err = get(tx, bAccess, hash, &a)
		return err
	})
	return
}

func (s *BoltStore) ListFamilies() (out []Family, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bFamilies).ForEach(func(_, v []byte) error {
			var f Family
			if err := json.Unmarshal(v, &f); err != nil {
				return err
			}
			out = append(out, f)
			return nil
		})
	})
	return
}

func (s *BoltStore) RevokeFamily(id string) (existed bool, err error) {
	err = s.db.Update(func(tx *bolt.Tx) (err error) {
		existed, err = revokeTx(tx, id)
		return
	})
	return
}

func (s *BoltStore) Purge(now time.Time) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		for _, name := range [][]byte{bCodes, bAccess} {
			bk := tx.Bucket(name)
			var del [][]byte
			err := bk.ForEach(func(k, v []byte) error {
				var rec struct{ Expires time.Time }
				if err := json.Unmarshal(v, &rec); err != nil {
					return err
				}
				if now.After(rec.Expires) {
					del = append(del, append([]byte(nil), k...))
				}
				return nil
			})
			if err != nil {
				return err
			}
			for _, k := range del {
				if err := bk.Delete(k); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func (s *BoltStore) DeleteCodes() error {
	return s.db.Update(func(tx *bolt.Tx) error {
		if err := tx.DeleteBucket(bCodes); err != nil {
			return err
		}
		_, err := tx.CreateBucket(bCodes)
		return err
	})
}

func (s *BoltStore) Close() error { return s.db.Close() }
