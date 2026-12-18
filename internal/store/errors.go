// Package store holds the data-access layer over the mail and panel SQLite
// databases.
package store

import (
	"errors"

	"mailbaa/internal/addr"
)

var (
	ErrNotFound       = errors.New("not found")
	ErrExists         = errors.New("already exists")
	ErrInvalidDomain  = addr.ErrInvalidDomain
	ErrDomainNotEmpty = errors.New("domain still has mailboxes")
	ErrLimitExceeded  = errors.New("limit exceeded")
	ErrInvalidAddress = addr.ErrInvalidAddress
	ErrInvalidRole    = errors.New("invalid role")
	ErrInvalidName    = errors.New("invalid username")
	// ErrInvalidSpamAction is a spam action other than SpamReject/SpamJunk.
	ErrInvalidSpamAction = errors.New("invalid spam action")
	// ErrTooManyForwards is a forwarding with more than MaxForwardTargets
	// targets (ruling R41).
	ErrTooManyForwards = errors.New("too many forwarding targets")
)
