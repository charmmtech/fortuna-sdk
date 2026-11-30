package fortuna

import (
	"errors"
	"fmt"
)

// Code identifies why a draw or verification failed. The same codes are used by every
// fortuna-v1 library, so test vectors can check them.
type Code string

const (
	ErrInvalidInput        Code = "INVALID_INPUT"
	ErrInvalidSeed         Code = "INVALID_SEED"
	ErrInvalidSubjectID    Code = "INVALID_SUBJECT_ID"
	ErrNoTickets           Code = "NO_TICKETS"
	ErrInvalidTicket       Code = "INVALID_TICKET"
	ErrDuplicateTicket     Code = "DUPLICATE_TICKET"
	ErrUnknownNetwork      Code = "UNKNOWN_NETWORK"
	ErrInvalidBeacon       Code = "INVALID_BEACON"
	ErrBeaconMismatch      Code = "BEACON_MISMATCH"
	ErrRoundMismatch       Code = "ROUND_MISMATCH"
	ErrUnsupportedVersion  Code = "UNSUPPORTED_VERSION"
	ErrCommitmentMismatch  Code = "COMMITMENT_MISMATCH"
	ErrTicketsNotCanonical Code = "TICKETS_NOT_CANONICAL"
	ErrTicketsHashMismatch Code = "TICKETS_HASH_MISMATCH"
	ErrResultMismatch      Code = "RESULT_MISMATCH"
)

// Error is a fortuna failure with a stable code.
type Error struct {
	Code    Code
	Message string
}

func (err *Error) Error() string {
	return string(err.Code) + ": " + err.Message
}

func newError(code Code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// CodeOf returns the fortuna code of err, or "" when err is not a fortuna error.
func CodeOf(err error) Code {
	var fortunaErr *Error
	if errors.As(err, &fortunaErr) {
		return fortunaErr.Code
	}
	return ""
}
