package clickhouse

import (
	"database/sql/driver"
	"errors"
	"io"
	"net"
	"syscall"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
)

// maxStallDelay is the longest pause between attempts while the server is unreachable or out of
// resources.
const maxStallDelay = 30 * time.Second

// ClickHouse exception codes that say the server cannot take work right now, whatever the rows
// look like.
var transientCodes = map[int32]bool{
	159: true, // TIMEOUT_EXCEEDED
	202: true, // TOO_MANY_SIMULTANEOUS_QUERIES
	203: true, // NO_FREE_CONNECTION
	209: true, // SOCKET_TIMEOUT
	210: true, // NETWORK_ERROR
	241: true, // MEMORY_LIMIT_EXCEEDED
	242: true, // TABLE_IS_READ_ONLY
	252: true, // TOO_MANY_PARTS
	319: true, // UNKNOWN_STATUS_OF_INSERT
	425: true, // SYSTEM_ERROR
}

// isTransient reports whether err is the server's condition and not the rows': it is down, cut off,
// or out of memory or parts. Retrying such a batch later can succeed, and dropping it would lose
// logs that were fine. A row the server rejects for its content is a different error and is not here.
func isTransient(err error) bool {
	if err == nil {
		return false
	}

	var ex *clickhouse.Exception
	if errors.As(err, &ex) {
		return transientCodes[ex.Code]
	}

	var ne net.Error
	var op *net.OpError

	return errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, driver.ErrBadConn) ||
		errors.Is(err, clickhouse.ErrAcquireConnTimeout) ||
		errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.As(err, &op) ||
		errors.As(err, &ne)
}
