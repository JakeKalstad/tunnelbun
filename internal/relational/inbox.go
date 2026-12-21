package relational

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"tunnelbun/internal/core"
)

const inboxTTL = 7 * 24 * time.Hour

type InboxRepository struct {
	db      *sql.DB
	dialect Dialect
	owner   string
	cipher  *CredentialCipher
}

// OpenInbox installs a backward-compatible, additive feature table after the
// installation has been claimed. Older controllers ignore this table.
func OpenInbox(ctx context.Context, db *sql.DB, dialect Dialect, owner string, cipher *CredentialCipher) (*InboxRepository, error) {
	if cipher == nil || owner == "" {
		return nil, errors.New("inbox encryption key and controller owner required")
	}
	r := &InboxRepository{db, dialect, owner, cipher}
	err := r.transaction(ctx, func(s *Store) error {
		if err := s.exec(ctx, `CREATE TABLE IF NOT EXISTS device_inbox (
			id TEXT PRIMARY KEY NOT NULL,
			device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
			sender TEXT NOT NULL, sender_device TEXT NOT NULL,
			body TEXT NOT NULL, created BIGINT NOT NULL)`); err != nil {
			return err
		}
		return s.exec(ctx, "CREATE INDEX IF NOT EXISTS device_inbox_device_idx ON device_inbox(device_id,created)")
	})
	return r, err
}

func (r *InboxRepository) transaction(ctx context.Context, fn func(*Store) error) error {
	return WithinTx(ctx, r.db, r.dialect, func(s *Store) error {
		if err := s.checkOwner(ctx, r.owner); err != nil {
			return err
		}
		return fn(s)
	})
}
func (r *InboxRepository) prune(ctx context.Context, s *Store) error {
	return s.exec(ctx, "DELETE FROM device_inbox WHERE created<=? OR device_id IN (SELECT id FROM devices WHERE revoked=true)", time.Now().Add(-inboxTTL).Unix())
}
func (r *InboxRepository) Send(ctx context.Context, m core.InboxMessage) error {
	return r.transaction(ctx, func(s *Store) error {
		if err := r.prune(ctx, s); err != nil {
			return err
		}
		var count, total int
		if err := s.db.QueryRowContext(ctx, s.query("SELECT COUNT(*) FROM device_inbox WHERE device_id=?"), m.Device).Scan(&count); err != nil {
			return err
		}
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM device_inbox").Scan(&total); err != nil {
			return err
		}
		if count >= 100 || total >= 10000 {
			return core.ErrFull
		}
		body, err := r.cipher.seal("device-inbox", m.ID+":"+m.Device, []byte(m.Text))
		if err != nil {
			return err
		}
		return s.affected(ctx, `INSERT INTO device_inbox(id,device_id,sender,sender_device,body,created)
			SELECT ?,id,?,?,?,? FROM devices WHERE id=? AND revoked=false`,
			m.ID, m.Sender, m.SenderDevice, string(body), m.Created.Unix(), m.Device)
	})
}
func (r *InboxRepository) List(ctx context.Context, device string) ([]core.InboxMessage, error) {
	out := []core.InboxMessage{}
	err := r.transaction(ctx, func(s *Store) error {
		if err := r.prune(ctx, s); err != nil {
			return err
		}
		// Query against the transaction, not the pool (SQLite has one connection).
		tx := s.db.(*sql.Tx)
		rows, err := tx.QueryContext(ctx, s.query("SELECT id,sender,sender_device,body,created FROM device_inbox WHERE device_id=? ORDER BY created,id LIMIT 100"), device)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			m := core.InboxMessage{Device: device}
			var body string
			var created int64
			if err := rows.Scan(&m.ID, &m.Sender, &m.SenderDevice, &body, &created); err != nil {
				return err
			}
			plain, err := r.cipher.open("device-inbox", m.ID+":"+device, []byte(body))
			if err != nil {
				return err
			}
			m.Text, m.Created = string(plain), time.Unix(created, 0).UTC()
			out = append(out, m)
		}
		return rows.Err()
	})
	return out, err
}
func (r *InboxRepository) Delete(ctx context.Context, device, id string) error {
	return r.transaction(ctx, func(s *Store) error {
		return s.exec(ctx, "DELETE FROM device_inbox WHERE device_id=? AND id=?", device, id)
	})
}

// Count ignores expired rows even before the background cleanup runs.
func (r *InboxRepository) Count(ctx context.Context, device string) (int, error) {
	var count int
	err := r.transaction(ctx, func(s *Store) error {
		return s.db.QueryRowContext(ctx, s.query("SELECT COUNT(*) FROM device_inbox WHERE device_id=? AND created>?"), device, time.Now().Add(-inboxTTL).Unix()).Scan(&count)
	})
	return count, err
}
func (r *InboxRepository) Prune(ctx context.Context) error {
	return r.transaction(ctx, func(s *Store) error { return r.prune(ctx, s) })
}
