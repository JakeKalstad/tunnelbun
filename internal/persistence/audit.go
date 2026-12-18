package persistence

import "time"

type auditEvent struct {
	At                    time.Time
	Actor, Action, Target string
	Sequence              uint64
}

// AuditRecord contains only the previously recorded audit metadata.
type AuditRecord struct {
	ID     int64      `json:"id"`
	Source string     `json:"source"`
	Event  auditEvent `json:"event"`
}
