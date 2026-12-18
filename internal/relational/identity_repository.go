package relational

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
	"time"

	"tunnelbun/internal/core"
	"tunnelbun/internal/identity"
)

// IdentityRepository persists typed identity records. The domain store must
// serialize writes; independent controller processes must not share this store.
// Callers must initialize the relational schema before opening the repository.
type IdentityRepository struct {
	db              *sql.DB
	dialect         Dialect
	owner           string
	credentials     *CredentialCipher
	onUnknownCommit func(error)
}

var _ core.StateRepository[identity.State] = (*IdentityRepository)(nil)

func NewIdentityRepository(db *sql.DB, dialect Dialect) (*IdentityRepository, error) {
	if db == nil || (dialect != SQLite && dialect != Postgres) {
		return nil, errors.New("invalid identity database")
	}
	return &IdentityRepository{db: db, dialect: dialect}, nil
}

// rowSet describes only static, developer-defined table and column names.
// Values are always bound parameters, including composite keys.
type rowSet struct {
	table   string
	columns []string
	keys    int
	rows    map[string][]any
}

func table(name, columns string, keys int) rowSet {
	return rowSet{name, strings.Fields(columns), keys, map[string][]any{}}
}
func (r rowSet) add(values ...any) {
	// Length-prefix the string representation to avoid composite-key ambiguity.
	var key strings.Builder
	for _, v := range values[:r.keys] {
		s := fmt.Sprint(v)
		fmt.Fprintf(&key, "%d:%s", len(s), s)
	}
	r.rows[key.String()] = values
}
func sortedRows(r rowSet) []string {
	keys := make([]string, 0, len(r.rows))
	for k := range r.rows {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
func placeholders(n int) string       { return strings.TrimSuffix(strings.Repeat("?,", n), ",") }
func predicates(cols []string) string { return strings.Join(cols, "=? AND ") + "=?" }
func removeRows(ctx context.Context, s *Store, old, next rowSet) error {
	for _, k := range sortedRows(old) {
		if _, ok := next.rows[k]; !ok {
			if err := s.affected(ctx, "DELETE FROM "+old.table+" WHERE "+predicates(old.columns[:old.keys]), old.rows[k][:old.keys]...); err != nil {
				return err
			}
		}
	}
	return nil
}
func putRows(ctx context.Context, s *Store, old, next rowSet) error {
	for _, k := range sortedRows(next) {
		v := next.rows[k]
		before, exists := old.rows[k]
		if exists && reflect.DeepEqual(before, v) {
			continue
		}
		var err error
		v, err = s.credentials.protectRow(next.table, v)
		if err != nil {
			return err
		}
		if !exists {
			if err := s.exec(ctx, "INSERT INTO "+next.table+"("+strings.Join(next.columns, ",")+") VALUES("+placeholders(len(v))+")", v...); err != nil {
				return err
			}
			continue
		}
		if len(v) == next.keys {
			continue
		}
		args := append(append([]any{}, v[next.keys:]...), v[:next.keys]...)
		where := predicates(next.columns[:next.keys])
		// Compare the exact prior row for versioned credentials, invitations,
		// and desired workloads, in addition to controller ownership fencing.
		switch next.table {
		case "users", "oidc_clients", "identity_invites", "execution_workloads":
			where += " AND " + predicates(next.columns[next.keys:])
			args = append(args, before[next.keys:]...)
		}
		if err := s.affected(ctx, "UPDATE "+next.table+" SET "+strings.Join(next.columns[next.keys:], "=?,")+"=? WHERE "+where, args...); err != nil {
			return err
		}
	}
	return nil
}
func date(t time.Time) string               { return t.UTC().Format(time.RFC3339Nano) }
func parseDate(s string) (time.Time, error) { return time.Parse(time.RFC3339Nano, s) }
func keyID(b []byte) string                 { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func identityRows(d identity.State) []rowSet {
	users := table("users", "id username name email password_hash source disabled version", 1)
	groups := table("groups", "name description", 1)
	memberships := table("group_memberships", "user_id group_name", 2)
	mfa := table("mfa_credentials", "user_id secret last_step", 1)
	recovery := table("recovery_codes", "user_id code_hash", 2)
	clients := table("oidc_clients", "id name redirect_uri secret_hash public version", 1)
	policy := table("identity_policy", "id mfa_required", 1)
	keys := table("signing_keys", "id key_bytes active expires", 1)
	invites := table("identity_invites", "token_hash id network_id issuer recipient created expires used_by revoked", 1)
	for _, u := range d.Users {
		users.add(u.ID, u.Username, u.Name, u.Email, u.PasswordHash, u.Source, u.Disabled, u.Version)
		for _, g := range u.Groups {
			memberships.add(u.ID, g)
		}
		if u.MFASecret != "" {
			mfa.add(u.ID, u.MFASecret, u.MFALast)
		}
		for _, h := range u.RecoveryHashes {
			recovery.add(u.ID, h)
		}
	}
	for _, g := range d.Groups {
		groups.add(g.Name, g.Description)
	}
	for _, c := range d.Clients {
		clients.add(c.ID, c.Name, c.RedirectURI, c.SecretHash, c.Public, c.Version)
	}
	policy.add(1, d.MFARequired)
	if len(d.Key) > 0 {
		keys.add(keyID(d.Key), d.Key, true, "")
	}
	for _, k := range d.RetiredKeys {
		keys.add(keyID(k.Public), k.Public, false, date(k.Until))
	}
	for hash, v := range d.Invitations {
		invites.add(hash, v.ID, v.Network, v.Issuer, v.Recipient, date(v.Created), date(v.Expires), v.UsedBy, v.Revoked)
	}
	return []rowSet{users, groups, memberships, mfa, recovery, clients, policy, keys, invites}
}

// changedEntities projects only changed identity records into SQL row sets.
// Group membership updates retain the user's old and new membership collections,
// credential version, and invitation changes in the same transaction.
func changedEntities[K comparable, V any](old, next map[K]V) (map[K]V, map[K]V) {
	a, b := map[K]V{}, map[K]V{}
	for k, v := range old {
		w, ok := next[k]
		if !ok || !reflect.DeepEqual(v, w) {
			a[k] = v
			if ok {
				b[k] = w
			}
		}
	}
	for k, v := range next {
		if _, ok := old[k]; !ok {
			b[k] = v
		}
	}
	return a, b
}
func identityChanges(old, next identity.State) (identity.State, identity.State) {
	a, b := identity.State{MFARequired: old.MFARequired}, identity.State{MFARequired: next.MFARequired}
	a.Users, b.Users = changedEntities(old.Users, next.Users)
	a.Groups, b.Groups = changedEntities(old.Groups, next.Groups)
	a.Clients, b.Clients = changedEntities(old.Clients, next.Clients)
	a.Invitations, b.Invitations = changedEntities(old.Invitations, next.Invitations)
	if !reflect.DeepEqual(old.Key, next.Key) || !reflect.DeepEqual(old.RetiredKeys, next.RetiredKeys) {
		a.Key, b.Key = old.Key, next.Key
		a.RetiredKeys, b.RetiredKeys = old.RetiredKeys, next.RetiredKeys
	}
	return a, b
}
func (r *IdentityRepository) Initialize(next identity.State) error {
	return r.commit(identity.State{}, next, true)
}
func (r *IdentityRepository) Commit(previous, next identity.State) error {
	return r.commit(previous, next, false)
}
func (r *IdentityRepository) commit(previous, next identity.State, initial bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	err := WithinTx(ctx, r.db, r.dialect, func(s *Store) error {
		if err := s.checkOwner(ctx, r.owner); err != nil {
			return err
		}
		s.credentials = r.credentials
		return commitIdentity(ctx, s, previous, next, initial)
	})
	return checkCommitOutcome(err, r.onUnknownCommit)
}

func commitIdentity(ctx context.Context, s *Store, previous, next identity.State, initial bool) error {
	a, b := previous, next
	if !initial {
		a, b = identityChanges(previous, next)
	}
	old, cur := identityRows(a), identityRows(b)
	if initial {
		if err := s.exec(ctx, "INSERT INTO identity_repository_state(id) VALUES(1)"); err != nil {
			return err
		}
		old[6].rows = map[string][]any{}
	} else {
		if err := s.affected(ctx, "UPDATE identity_repository_state SET id=1 WHERE id=1"); err != nil {
			return err
		}
	}
	// Reverse dependency order for deletion, parent-first for insertion. Old
	// signing key must be deleted before activating the replacement key.
	for i := len(old) - 1; i >= 0; i-- {
		if err := removeRows(ctx, s, old[i], cur[i]); err != nil {
			return err
		}
	}
	for i := range cur {
		if err := putRows(ctx, s, old[i], cur[i]); err != nil {
			return err
		}
	}
	var last uint64
	if len(previous.Audit) > 0 {
		last = previous.Audit[len(previous.Audit)-1].Sequence
	}
	for _, a := range next.Audit {
		if a.Sequence <= last {
			continue
		}
		if a.Sequence != last+1 {
			return errors.New("noncontiguous identity audit sequence")
		}
		if err := s.AppendAudit(ctx, Audit{Source: "identity", Sequence: int64(a.Sequence), At: a.At, Actor: a.Actor, Action: a.Action, Target: a.Target}); err != nil {
			return err
		}
		last = a.Sequence
	}
	return nil
}

// Load reads a consistent snapshot and distinguishes missing initialization from
// a damaged initialized repository. Audit records remain durable; only the
// domain's bounded recent history is loaded into memory.
func (r *IdentityRepository) Load() (identity.State, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var d identity.State
	opts := &sql.TxOptions{}
	if r.dialect == Postgres {
		opts.Isolation = sql.LevelRepeatableRead
		opts.ReadOnly = true
	}
	tx, err := r.db.BeginTx(ctx, opts)
	if err != nil {
		return d, err
	}
	defer tx.Rollback()
	var marker int
	if err = tx.QueryRowContext(ctx, "SELECT id FROM identity_repository_state WHERE id=1").Scan(&marker); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			var n int
			if e := tx.QueryRowContext(ctx, "SELECT (SELECT COUNT(*) FROM users)+(SELECT COUNT(*) FROM identity_policy)+(SELECT COUNT(*) FROM signing_keys)+(SELECT COUNT(*) FROM groups)+(SELECT COUNT(*) FROM oidc_clients)+(SELECT COUNT(*) FROM identity_invites)+(SELECT COUNT(*) FROM audit_events WHERE source='identity')").Scan(&n); e != nil {
				return d, e
			}
			if n == 0 {
				return d, os.ErrNotExist
			}
			return d, errors.New("identity initialization marker missing")
		}
		return d, err
	}
	d = identity.State{Users: map[string]identity.User{}, Groups: map[string]identity.Group{}, Clients: map[string]identity.Client{}, Invitations: map[string]identity.Invitation{}}
	ids := map[string]string{}
	read := func(q string, scan func(*sql.Rows) error) error {
		rows, e := tx.QueryContext(ctx, q)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			if e = scan(rows); e != nil {
				return e
			}
		}
		return rows.Err()
	}
	if err = read("SELECT id,username,name,email,password_hash,source,disabled,version FROM users", func(rows *sql.Rows) error {
		var u identity.User
		if e := rows.Scan(&u.ID, &u.Username, &u.Name, &u.Email, &u.PasswordHash, &u.Source, &u.Disabled, &u.Version); e != nil {
			return e
		}
		ids[u.ID] = u.Username
		d.Users[u.Username] = u
		return nil
	}); err != nil {
		return d, err
	}
	if err = read("SELECT name,description FROM groups", func(rows *sql.Rows) error {
		var g identity.Group
		if e := rows.Scan(&g.Name, &g.Description); e != nil {
			return e
		}
		d.Groups[g.Name] = g
		return nil
	}); err != nil {
		return d, err
	}
	if err = read("SELECT user_id,group_name FROM group_memberships ORDER BY group_name", func(rows *sql.Rows) error {
		var id, g string
		if e := rows.Scan(&id, &g); e != nil {
			return e
		}
		u, ok := d.Users[ids[id]]
		if !ok {
			return errors.New("orphan membership")
		}
		u.Groups = append(u.Groups, g)
		d.Users[u.Username] = u
		return nil
	}); err != nil {
		return d, err
	}
	if err = read("SELECT user_id,secret,last_step FROM mfa_credentials", func(rows *sql.Rows) error {
		var id, secret string
		var step int64
		if e := rows.Scan(&id, &secret, &step); e != nil {
			return e
		}
		u, ok := d.Users[ids[id]]
		if !ok {
			return errors.New("orphan MFA")
		}
		if r.credentials != nil {
			b, e := r.credentials.open("mfa", id, []byte(secret))
			if e != nil {
				return e
			}
			secret = string(b)
		}
		u.MFASecret = secret
		u.MFALast = step
		d.Users[u.Username] = u
		return nil
	}); err != nil {
		return d, err
	}
	if err = read("SELECT user_id,code_hash FROM recovery_codes ORDER BY code_hash", func(rows *sql.Rows) error {
		var id, h string
		if e := rows.Scan(&id, &h); e != nil {
			return e
		}
		u, ok := d.Users[ids[id]]
		if !ok {
			return errors.New("orphan recovery code")
		}
		u.RecoveryHashes = append(u.RecoveryHashes, h)
		d.Users[u.Username] = u
		return nil
	}); err != nil {
		return d, err
	}
	if err = read("SELECT id,name,redirect_uri,secret_hash,public,version FROM oidc_clients", func(rows *sql.Rows) error {
		var c identity.Client
		if e := rows.Scan(&c.ID, &c.Name, &c.RedirectURI, &c.SecretHash, &c.Public, &c.Version); e != nil {
			return e
		}
		d.Clients[c.ID] = c
		return nil
	}); err != nil {
		return d, err
	}
	if err = tx.QueryRowContext(ctx, "SELECT mfa_required FROM identity_policy WHERE id=1").Scan(&d.MFARequired); err != nil {
		return d, err
	}
	if err = read("SELECT id,key_bytes,active,expires FROM signing_keys ORDER BY expires", func(rows *sql.Rows) error {
		var id string
		var b []byte
		var active bool
		var expires string
		if e := rows.Scan(&id, &b, &active, &expires); e != nil {
			return e
		}
		if active {
			if r.credentials != nil {
				var e error
				b, e = r.credentials.open("signing", id, b)
				if e != nil {
					return e
				}
				if keyID(b) != id {
					return errors.New("signing key identifier mismatch")
				}
			}
			d.Key = b
			return nil
		}
		t, e := parseDate(expires)
		if e != nil {
			return e
		}
		d.RetiredKeys = append(d.RetiredKeys, identity.RetiredSigningKey{Public: b, Until: t})
		return nil
	}); err != nil {
		return d, err
	}
	if len(d.Key) == 0 {
		return d, errors.New("missing active signing key")
	}
	if err = read("SELECT token_hash,id,network_id,issuer,recipient,created,expires,used_by,revoked FROM identity_invites", func(rows *sql.Rows) error {
		var h, c, x string
		var v identity.Invitation
		if e := rows.Scan(&h, &v.ID, &v.Network, &v.Issuer, &v.Recipient, &c, &x, &v.UsedBy, &v.Revoked); e != nil {
			return e
		}
		var e error
		v.Created, e = parseDate(c)
		if e != nil {
			return e
		}
		v.Expires, e = parseDate(x)
		if e != nil {
			return e
		}
		d.Invitations[h] = v
		return nil
	}); err != nil {
		return d, err
	}
	if err = read("SELECT sequence,at,actor,action,target FROM (SELECT sequence,at,actor,action,target FROM audit_events WHERE source='identity' ORDER BY sequence DESC LIMIT 1000) AS recent ORDER BY sequence", func(rows *sql.Rows) error {
		var a identity.Event
		var at string
		if e := rows.Scan(&a.Sequence, &at, &a.Actor, &a.Action, &a.Target); e != nil {
			return e
		}
		var e error
		a.At, e = parseDate(at)
		if e != nil {
			return e
		}
		d.Audit = append(d.Audit, a)
		return nil
	}); err != nil {
		return d, err
	}
	return d, tx.Commit()
}
