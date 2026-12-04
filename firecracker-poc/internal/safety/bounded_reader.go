package safety

import (
	"bytes"
	"errors"
	"io"
	"sync"
)

const (
	// MaxSerialBytes caps guest serial console output per POC run (64 KiB).
	MaxSerialBytes int64 = 64 * 1024

	// MaxLogStreamBytes caps each individual diagnostic log stream per POC run (1 MiB).
	MaxLogStreamBytes int64 = 1024 * 1024

	// MaxTotalRunLogBytes caps combined diagnostic log bytes across all streams in a POC run (2 MiB).
	MaxTotalRunLogBytes int64 = 2 * 1024 * 1024

	defaultReadChunkSize int64 = 32 * 1024
	maxConsecutiveEmpty        = 100
)

var (
	// ErrNilReader is returned when a nil io.Reader is supplied.
	ErrNilReader = errors.New("reader must not be nil")

	// ErrNegativeLimit is returned when a negative byte limit is configured.
	ErrNegativeLimit = errors.New("byte limit must not be negative")

	// ErrInvalidReadCount is returned when an underlying reader returns a negative byte count.
	ErrInvalidReadCount = errors.New("reader returned negative byte count")
)

// ByteBudget enforces a shared maximum byte allowance across multiple streams.
// All methods are safe for concurrent use.
type ByteBudget struct {
	mu        sync.Mutex
	remaining int64
}

// NewByteBudget creates a ByteBudget allowing up to maxBytes total retained bytes.
func NewByteBudget(maxBytes int64) (*ByteBudget, error) {
	if maxBytes < 0 {
		return nil, ErrNegativeLimit
	}
	return &ByteBudget{remaining: maxBytes}, nil
}

// Remaining returns the number of unconsumed bytes left in the budget.
func (b *ByteBudget) Remaining() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.remaining
}

func (b *ByteBudget) reserve(requested int64) int64 {
	if requested <= 0 {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.remaining <= 0 {
		return 0
	}
	if requested > b.remaining {
		granted := b.remaining
		b.remaining = 0
		return granted
	}
	b.remaining -= requested
	return requested
}

func (b *ByteBudget) release(unused int64) {
	if unused <= 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.remaining += unused
}

// BoundedReader wraps an io.Reader and caps how many bytes can be read through it.
// When the configured limit (or optional shared ByteBudget) is reached, it probes
// for one unread byte in the underlying reader so Truncated reports accurately
// whether input exceeded the cap.
//
// Individual BoundedReader instances are not safe for concurrent Read calls,
// though multiple BoundedReaders may share one ByteBudget concurrently.
type BoundedReader struct {
	src       io.Reader
	limit     int64
	budget    *ByteBudget
	readBytes int64
	truncated bool
	eof       bool
}

// NewBoundedReader returns a BoundedReader that never yields more than limit bytes.
func NewBoundedReader(src io.Reader, limit int64) (*BoundedReader, error) {
	return NewBoundedReaderWithBudget(src, limit, nil)
}

// NewBoundedReaderWithBudget returns a BoundedReader bounded by both limit and
// an optional shared ByteBudget.
func NewBoundedReaderWithBudget(src io.Reader, limit int64, budget *ByteBudget) (*BoundedReader, error) {
	if src == nil {
		return nil, ErrNilReader
	}
	if limit < 0 {
		return nil, ErrNegativeLimit
	}
	return &BoundedReader{
		src:    src,
		limit:  limit,
		budget: budget,
	}, nil
}

// Truncated reports whether unread bytes remained after reaching the cap.
func (br *BoundedReader) Truncated() bool {
	return br.truncated
}

// BytesRead returns the number of bytes delivered through this reader.
func (br *BoundedReader) BytesRead() int64 {
	return br.readBytes
}

// Read reads up to len(p) bytes from the underlying reader without exceeding
// the configured byte cap or shared budget.
func (br *BoundedReader) Read(p []byte) (int, error) {
	if br.eof {
		return 0, io.EOF
	}

	streamRemaining := br.limit - br.readBytes
	if streamRemaining <= 0 {
		return 0, br.probeForExcess()
	}
	if len(p) == 0 {
		return 0, nil
	}

	toRead := streamRemaining
	if int64(len(p)) < toRead {
		toRead = int64(len(p))
	}

	if br.budget != nil {
		toRead = br.budget.reserve(toRead)
		if toRead <= 0 {
			return 0, br.probeForExcess()
		}
	}

	var n int
	var err error
	for empty := 0; empty < maxConsecutiveEmpty; empty++ {
		n, err = br.src.Read(p[:toRead])
		if n < 0 {
			if br.budget != nil {
				br.budget.release(toRead)
			}
			return 0, ErrInvalidReadCount
		}
		if n > 0 || err != nil {
			break
		}
	}

	if br.budget != nil {
		br.budget.release(toRead - int64(n))
	}

	if n == 0 && err == nil {
		return 0, io.ErrNoProgress
	}

	br.readBytes += int64(n)

	if err == io.EOF {
		br.eof = true
		return n, io.EOF
	}
	if err != nil {
		return n, err
	}

	hitStreamLimit := br.readBytes >= br.limit
	hitBudgetLimit := br.budget != nil && int64(n) == toRead && br.budget.Remaining() == 0
	if hitStreamLimit || hitBudgetLimit {
		return n, br.probeForExcess()
	}

	return n, nil
}

func (br *BoundedReader) probeForExcess() error {
	var probe [1]byte
	for empty := 0; empty < maxConsecutiveEmpty; empty++ {
		n, err := br.src.Read(probe[:])
		if n < 0 {
			return ErrInvalidReadCount
		}
		if n > 0 {
			br.truncated = true
			br.eof = true
			return io.EOF
		}
		if err == io.EOF {
			br.eof = true
			return io.EOF
		}
		if err != nil {
			return err
		}
	}
	return io.ErrNoProgress
}

// BoundedReadResult holds the retained bytes from a bounded read along with
// whether excess data was discarded.
type BoundedReadResult struct {
	Data      []byte
	Truncated bool
}

// ReadBounded reads from r without retaining more than maxBytes bytes.
// Memory grows incrementally in bounded chunks as data arrives rather than
// preallocating maxBytes upfront.
func ReadBounded(r io.Reader, maxBytes int64) (BoundedReadResult, error) {
	return ReadBoundedWithBudget(r, maxBytes, nil)
}

// ReadBoundedWithBudget reads from r without retaining more than maxBytes bytes
// or exceeding budget (when non-nil).
func ReadBoundedWithBudget(r io.Reader, maxBytes int64, budget *ByteBudget) (BoundedReadResult, error) {
	br, err := NewBoundedReaderWithBudget(r, maxBytes, budget)
	if err != nil {
		return BoundedReadResult{}, err
	}

	if maxBytes == 0 {
		var probe [1]byte
		_, readErr := br.Read(probe[:])
		if readErr == io.EOF {
			readErr = nil
		}
		return BoundedReadResult{
			Data:      nil,
			Truncated: br.Truncated(),
		}, readErr
	}

	chunkSize := defaultReadChunkSize
	if maxBytes < chunkSize {
		chunkSize = maxBytes
	}
	buf := make([]byte, chunkSize)

	var out bytes.Buffer
	for {
		n, readErr := br.Read(buf)
		if n > 0 {
			out.Write(buf[:n])
		}
		if readErr == io.EOF {
			return BoundedReadResult{
				Data:      out.Bytes(),
				Truncated: br.Truncated(),
			}, nil
		}
		if readErr != nil {
			return BoundedReadResult{
				Data:      out.Bytes(),
				Truncated: br.Truncated(),
			}, readErr
		}
	}
}
