package relational

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	webpush "github.com/SherClockHolmes/webpush-go"
	"tunnelbun/internal/core"
	"tunnelbun/internal/mobilepush"
)

type PushRepository struct{ base *InboxRepository }

func OpenPush(ctx context.Context, db *sql.DB, dialect Dialect, owner string, cipher *CredentialCipher) (*PushRepository, string, string, error) {
	if cipher == nil || owner == "" {
		return nil, "", "", errors.New("push encryption key and controller owner required")
	}
	r := &PushRepository{&InboxRepository{db: db, dialect: dialect, owner: owner, cipher: cipher}}
	var private, public string
	err := r.base.transaction(ctx, func(s *Store) error {
		if err := s.exec(ctx, `CREATE TABLE IF NOT EXISTS mobile_push_keys (id INTEGER PRIMARY KEY, private_key TEXT NOT NULL, public_key TEXT NOT NULL)`); err != nil {
			return err
		}
		if err := s.exec(ctx, `CREATE TABLE IF NOT EXISTS mobile_push_subscriptions (
			endpoint_hash TEXT PRIMARY KEY NOT NULL,
			device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
			owner_id TEXT NOT NULL, encrypted TEXT NOT NULL, updated BIGINT NOT NULL)`); err != nil {
			return err
		}
		if err := s.exec(ctx, "CREATE INDEX IF NOT EXISTS mobile_push_device_idx ON mobile_push_subscriptions(device_id)"); err != nil {
			return err
		}
		var encoded string
		err := s.db.QueryRowContext(ctx, "SELECT private_key,public_key FROM mobile_push_keys WHERE id=1").Scan(&encoded, &public)
		if errors.Is(err, sql.ErrNoRows) {
			private, public, err = webpush.GenerateVAPIDKeys()
			if err != nil {
				return err
			}
			b, e := cipher.seal("push-vapid", "1", []byte(private))
			if e != nil {
				return e
			}
			return s.exec(ctx, "INSERT INTO mobile_push_keys(id,private_key,public_key) VALUES(1,?,?)", string(b), public)
		}
		if err != nil {
			return err
		}
		b, err := cipher.open("push-vapid", "1", []byte(encoded))
		private = string(b)
		return err
	})
	return r, private, public, err
}
func (r *PushRepository) prune(ctx context.Context, s *Store) error {
	return s.exec(ctx, "DELETE FROM mobile_push_subscriptions WHERE updated<=? OR device_id IN (SELECT id FROM devices WHERE revoked=true)", time.Now().Add(-180*24*time.Hour).Unix())
}
func (r *PushRepository) Register(ctx context.Context, reg core.PushRegistration) error {
	if err := mobilepush.Validate(reg.Subscription); err != nil {
		return core.ErrInvalid
	}
	hash := core.Hash(reg.Subscription.Endpoint)
	return r.base.transaction(ctx, func(s *Store) error {
		if err := r.prune(ctx, s); err != nil {
			return err
		}
		var previousOwner string
		err := s.db.QueryRowContext(ctx, s.query("SELECT owner_id FROM mobile_push_subscriptions WHERE endpoint_hash=?"), hash).Scan(&previousOwner)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err == nil && previousOwner != reg.OwnerID {
			return core.ErrDenied
		}
		// One browser endpoint can be moved between devices owned by the same account.
		if err := s.exec(ctx, "DELETE FROM mobile_push_subscriptions WHERE endpoint_hash=? AND owner_id=?", hash, reg.OwnerID); err != nil {
			return err
		}
		var count, total int
		if err := s.db.QueryRowContext(ctx, s.query("SELECT COUNT(*) FROM mobile_push_subscriptions WHERE device_id=?"), reg.Device).Scan(&count); err != nil {
			return err
		}
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM mobile_push_subscriptions").Scan(&total); err != nil {
			return err
		}
		if count >= 4 || total >= 10000 {
			return core.ErrFull
		}
		raw, err := json.Marshal(reg.Subscription)
		if err != nil {
			return err
		}
		b, err := r.base.cipher.seal("push-subscription", hash+":"+reg.Device+":"+reg.OwnerID, raw)
		if err != nil {
			return err
		}
		return s.affected(ctx, `INSERT INTO mobile_push_subscriptions(endpoint_hash,device_id,owner_id,encrypted,updated)
			SELECT ?,id,?,?,? FROM devices WHERE id=? AND revoked=false`, hash, reg.OwnerID, string(b), time.Now().Unix(), reg.Device)
	})
}

func (r *PushRepository) Remove(ctx context.Context, device, owner, endpoint string) error {
	return r.base.transaction(ctx, func(s *Store) error {
		return s.exec(ctx, "DELETE FROM mobile_push_subscriptions WHERE endpoint_hash=? AND device_id=? AND owner_id=?", core.Hash(endpoint), device, owner)
	})
}
func (r *PushRepository) List(ctx context.Context, device string) ([]core.PushRegistration, error) {
	out := []core.PushRegistration{}
	err := r.base.transaction(ctx, func(s *Store) error {
		if err := r.prune(ctx, s); err != nil {
			return err
		}
		rows, err := s.db.(*sql.Tx).QueryContext(ctx, s.query("SELECT endpoint_hash,owner_id,encrypted FROM mobile_push_subscriptions WHERE device_id=? LIMIT 4"), device)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			reg := core.PushRegistration{Device: device}
			var hash, encoded string
			if err := rows.Scan(&hash, &reg.OwnerID, &encoded); err != nil {
				return err
			}
			b, err := r.base.cipher.open("push-subscription", hash+":"+device+":"+reg.OwnerID, []byte(encoded))
			if err != nil {
				return err
			}
			if err = json.Unmarshal(b, &reg.Subscription); err != nil {
				return err
			}
			if core.Hash(reg.Subscription.Endpoint) != hash {
				return errors.New("invalid stored subscription")
			}
			out = append(out, reg)
		}
		return rows.Err()
	})
	return out, err
}

// Prune is also called by the controller's periodic storage maintenance.
func (r *PushRepository) Prune(ctx context.Context) error {
	return r.base.transaction(ctx, func(s *Store) error { return r.prune(ctx, s) })
}
