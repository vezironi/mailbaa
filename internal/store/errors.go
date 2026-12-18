// Package store holds the data-access layer over the mail and panel SQLite
// databases.
package store

import "errors"

var (
	ErrNotFound       = errors.New("not found")
	ErrExists         = errors.New("already exists")
	ErrInvalidDomain  = errors.New("invalid domain")
	ErrDomainNotEmpty = errors.New("domain still has mailboxes")
	ErrLimitExceeded  = errors.New("limit exceeded")
	ErrInvalidAddress = errors.New("invalid address")
	ErrInvalidRole    = errors.New("invalid role")
	ErrInvalidName    = errors.New("invalid username")
)
