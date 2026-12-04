package safety

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
)

type repeatByteReader struct {
	b byte
}

func (r repeatByteReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.b
	}
	return len(p), nil
}

type failingReader struct {
	chunks [][]byte
	err    error
	index  int
}

func (r *failingReader) Read(p []byte) (int, error) {
	if r.index < len(r.chunks) {
		n := copy(p, r.chunks[r.index])
		r.chunks[r.index] = r.chunks[r.index][n:]
		if len(r.chunks[r.index]) == 0 {
			r.index++
		}
		return n, nil
	}
	return 0, r.err
}

type zeroProgressReader struct{}

func (zeroProgressReader) Read([]byte) (int, error) {
	return 0, nil
}

func TestReadBoundedValidation(t *testing.T) {
	t.Parallel()

	if _, err := ReadBounded(nil, 10); !errors.Is(err, ErrNilReader) {
		t.Fatalf("ReadBounded(nil, 10) error = %v, want %v", err, ErrNilReader)
	}
	if _, err := ReadBounded(strings.NewReader("abc"), -1); !errors.Is(err, ErrNegativeLimit) {
		t.Fatalf("ReadBounded(reader, -1) error = %v, want %v", err, ErrNegativeLimit)
	}
	if _, err := NewByteBudget(-5); !errors.Is(err, ErrNegativeLimit) {
		t.Fatalf("NewByteBudget(-5) error = %v, want %v", err, ErrNegativeLimit)
	}
}

func TestReadBoundedLimits(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		inputLen      int64
		limit         int64
		wantLen       int
		wantTruncated bool
	}{
		{
			name:          "empty input small limit",
			inputLen:      0,
			limit:         16,
			wantLen:       0,
			wantTruncated: false,
		},
		{
			name:          "empty input zero limit",
			inputLen:      0,
			limit:         0,
			wantLen:       0,
			wantTruncated: false,
		},
		{
			name:          "non-empty input zero limit truncates",
			inputLen:      5,
			limit:         0,
			wantLen:       0,
			wantTruncated: true,
		},
		{
			name:          "below small limit",
			inputLen:      7,
			limit:         16,
			wantLen:       7,
			wantTruncated: false,
		},
		{
			name:          "exact small limit",
			inputLen:      16,
			limit:         16,
			wantLen:       16,
			wantTruncated: false,
		},
		{
			name:          "one byte over small limit",
			inputLen:      17,
			limit:         16,
			wantLen:       16,
			wantTruncated: true,
		},
		{
			name:          "serial exact 64 KiB limit",
			inputLen:      MaxSerialBytes,
			limit:         MaxSerialBytes,
			wantLen:       int(MaxSerialBytes),
			wantTruncated: false,
		},
		{
			name:          "serial over 64 KiB limit",
			inputLen:      MaxSerialBytes + 128,
			limit:         MaxSerialBytes,
			wantLen:       int(MaxSerialBytes),
			wantTruncated: true,
		},
		{
			name:          "individual log stream exact 1 MiB limit",
			inputLen:      MaxLogStreamBytes,
			limit:         MaxLogStreamBytes,
			wantLen:       int(MaxLogStreamBytes),
			wantTruncated: false,
		},
		{
			name:          "individual log stream over 1 MiB limit",
			inputLen:      MaxLogStreamBytes + 1,
			limit:         MaxLogStreamBytes,
			wantLen:       int(MaxLogStreamBytes),
			wantTruncated: true,
		},
		{
			name:          "total run logs exact 2 MiB limit",
			inputLen:      MaxTotalRunLogBytes,
			limit:         MaxTotalRunLogBytes,
			wantLen:       int(MaxTotalRunLogBytes),
			wantTruncated: false,
		},
		{
			name:          "total run logs over 2 MiB limit",
			inputLen:      MaxTotalRunLogBytes + 4096,
			limit:         MaxTotalRunLogBytes,
			wantLen:       int(MaxTotalRunLogBytes),
			wantTruncated: true,
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			src := io.LimitReader(repeatByteReader{b: 'x'}, tc.inputLen)
			res, err := ReadBounded(src, tc.limit)
			if err != nil {
				t.Fatalf("ReadBounded unexpected error: %v", err)
			}
			if len(res.Data) != tc.wantLen {
				t.Fatalf("len(Data) = %d, want %d", len(res.Data), tc.wantLen)
			}
			if res.Truncated != tc.wantTruncated {
				t.Fatalf("Truncated = %v, want %v", res.Truncated, tc.wantTruncated)
			}
			for i, b := range res.Data {
				if b != 'x' {
					t.Fatalf("unexpected byte at index %d: %q", i, b)
				}
			}
		})
	}
}

func TestReadBoundedInfiniteStreamStopsAtLimit(t *testing.T) {
	t.Parallel()

	res, err := ReadBounded(repeatByteReader{b: 'a'}, MaxSerialBytes)
	if err != nil {
		t.Fatalf("ReadBounded(infinite, MaxSerialBytes) error = %v", err)
	}
	if int64(len(res.Data)) != MaxSerialBytes {
		t.Fatalf("len(Data) = %d, want %d", len(res.Data), MaxSerialBytes)
	}
	if !res.Truncated {
		t.Fatal("Truncated = false, want true")
	}
}

func TestReadBoundedPreservesPartialDataOnError(t *testing.T) {
	t.Parallel()

	wantErr := errors.New("read failed")
	r := &failingReader{
		chunks: [][]byte{[]byte("hello "), []byte("world")},
		err:    wantErr,
	}

	res, err := ReadBounded(r, 64)
	if !errors.Is(err, wantErr) {
		t.Fatalf("error = %v, want %v", err, wantErr)
	}
	if string(res.Data) != "hello world" {
		t.Fatalf("Data = %q, want %q", string(res.Data), "hello world")
	}
	if res.Truncated {
		t.Fatal("Truncated = true, want false")
	}
}

func TestReadBoundedHandlesZeroProgressReader(t *testing.T) {
	t.Parallel()

	_, err := ReadBounded(zeroProgressReader{}, 32)
	if !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("error = %v, want %v", err, io.ErrNoProgress)
	}
}

func TestBoundedReaderConcurrentSharedRunBudget(t *testing.T) {
	t.Parallel()

	budget, err := NewByteBudget(MaxTotalRunLogBytes)
	if err != nil {
		t.Fatalf("NewByteBudget error: %v", err)
	}

	streams := []io.Reader{
		io.LimitReader(repeatByteReader{b: '1'}, MaxLogStreamBytes),
		io.LimitReader(repeatByteReader{b: '2'}, MaxLogStreamBytes),
		io.LimitReader(repeatByteReader{b: '3'}, MaxLogStreamBytes),
	}

	type outcome struct {
		result BoundedReadResult
		err    error
	}
	outcomes := make([]outcome, len(streams))

	var wg sync.WaitGroup
	for i, stream := range streams {
		i := i
		stream := stream
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, readErr := ReadBoundedWithBudget(stream, MaxLogStreamBytes, budget)
			outcomes[i] = outcome{result: res, err: readErr}
		}()
	}
	wg.Wait()

	var totalRetained int64
	var anyTruncated bool
	for i, out := range outcomes {
		if out.err != nil {
			t.Fatalf("stream %d error: %v", i, out.err)
		}
		if int64(len(out.result.Data)) > MaxLogStreamBytes {
			t.Fatalf("stream %d exceeded individual limit: %d", i, len(out.result.Data))
		}
		totalRetained += int64(len(out.result.Data))
		if out.result.Truncated {
			anyTruncated = true
		}
	}

	if totalRetained != MaxTotalRunLogBytes {
		t.Fatalf("totalRetained = %d, want %d", totalRetained, MaxTotalRunLogBytes)
	}
	if !anyTruncated {
		t.Fatal("expected at least one stream to report truncation under 2 MiB shared budget")
	}
	if budget.Remaining() != 0 {
		t.Fatalf("budget.Remaining() = %d, want 0", budget.Remaining())
	}
}

func TestBoundedReaderSmallReadsAndContentIntegrity(t *testing.T) {
	t.Parallel()

	payload := []byte("BUGLAB_POC_BOOT_OK:run-01\n")
	br, err := NewBoundedReader(bytes.NewReader(payload), int64(len(payload)))
	if err != nil {
		t.Fatalf("NewBoundedReader error: %v", err)
	}

	var collected bytes.Buffer
	buf := make([]byte, 4)
	for {
		n, readErr := br.Read(buf)
		if n > 0 {
			collected.Write(buf[:n])
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			t.Fatalf("Read error: %v", readErr)
		}
	}

	if !bytes.Equal(collected.Bytes(), payload) {
		t.Fatalf("collected = %q, want %q", collected.Bytes(), payload)
	}
	if br.Truncated() {
		t.Fatal("Truncated = true, want false")
	}
	if br.BytesRead() != int64(len(payload)) {
		t.Fatalf("BytesRead() = %d, want %d", br.BytesRead(), len(payload))
	}
}
