// Copyright 2026 The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import (
	"bytes"
	"errors"
	"io"
	"strings"
)

var errNilBodyReader = errors.New("nil body reader")

type bodyCopyState struct {
	reader io.LimitedReader
	buffer [32 * 1024]byte
}

func (w *WAF) copyBodyN(dst *BodyBuffer, src io.Reader, limit int64) (int64, error) {
	if limit <= 0 {
		return 0, nil
	}

	if src == nil {
		return 0, errNilBodyReader
	}

	available := limit
	switch reader := src.(type) {
	case *bytes.Reader:
		available = int64(reader.Len())
	case *bytes.Buffer:
		available = int64(reader.Len())
	case *strings.Reader:
		available = int64(reader.Len())
	}

	state := w.bodyCopyPool.Get().(*bodyCopyState)
	size := min(limit, max(1, available), int64(len(state.buffer)))
	buffer := state.buffer[:size:size]
	state.reader = io.LimitedReader{R: src, N: limit}
	defer func() {
		state.reader = io.LimitedReader{}
		clear(buffer)
		w.bodyCopyPool.Put(state)
	}()

	var (
		written int64
		err     error
	)
	for {
		n, readErr := state.reader.Read(buffer)
		if n > 0 {
			copied, writeErr := dst.Write(buffer[:n])
			written += int64(copied)
			if writeErr != nil {
				err = writeErr
				break
			}

			if copied != n {
				err = io.ErrShortWrite
				break
			}
		}

		if readErr != nil {
			if readErr != io.EOF {
				err = readErr
			}

			break
		}
	}

	if written == limit {
		return written, nil
	}

	if written < limit && err == nil {
		return written, io.EOF
	}

	return written, err
}

// bodyText snapshots the raw buffer without registering a connector reader.
// A body processor can publish different text, so compare before reusing it.
func (w *WAF) bodyText(src *BodyBuffer, limit int64, published string) (string, error) {
	if limit <= 0 {
		return "", nil
	}
	if src.writer == nil {
		data := src.buffer.Bytes()
		if int64(len(data)) > limit {
			data = data[:limit]
		}
		if published == string(data) {
			return published, nil
		}
		return string(data), nil
	}
	// Read from offset zero without moving the file's write position.
	state := w.bodyCopyPool.Get().(*bodyCopyState)
	defer func() {
		clear(state.buffer[:])
		w.bodyCopyPool.Put(state)
	}()
	var out strings.Builder
	out.Grow(int(min(src.length, limit, 1<<20)))
	_, err := io.CopyBuffer(&out, io.NewSectionReader(src.writer, 0, limit), state.buffer[:])
	return out.String(), err
}
