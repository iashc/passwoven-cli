package main

import (
	"bytes"
	"io"
)

const (
	masked = "******"
	// Shorter passwords also match ordinary text.
	minMasked = 6
)

// maskWriter replaces passwords, also when they are split across writes.
type maskWriter struct {
	out     io.Writer
	secrets [][]byte
	pending []byte
}

func newMaskWriter(out io.Writer, passwords []string) *maskWriter {
	w := &maskWriter{out: out}
	for _, password := range passwords {
		if len(password) >= minMasked {
			w.secrets = append(w.secrets, []byte(password))
		}
	}
	return w
}

func (w *maskWriter) Write(data []byte) (int, error) {
	w.pending = append(w.pending, data...)
	return len(data), w.flush(false)
}

func (w *maskWriter) Close() error { return w.flush(true) }

func (w *maskWriter) flush(final bool) error {
	var ready []byte
	rest := w.pending
	for {
		start, length := w.next(rest, final)
		ready = append(ready, rest[:start]...)
		if length == 0 {
			rest = rest[start:]
			break
		}
		ready = append(ready, masked...)
		rest = rest[start+length:]
	}
	w.pending = append([]byte(nil), rest...)
	if len(ready) == 0 {
		return nil
	}
	_, err := w.out.Write(ready)
	return err
}

// next finds the first password. With length 0 there is none, but data[start:] may begin one.
func (w *maskWriter) next(data []byte, final bool) (start, length int) {
	start = len(data)
	for _, secret := range w.secrets {
		if at := bytes.Index(data, secret); at >= 0 && (at < start || at == start && len(secret) > length) {
			start, length = at, len(secret)
		}
	}
	if final {
		return start, length
	}
	// An unfinished password that starts earlier, or is longer, goes first.
	for _, secret := range w.secrets {
		for size := min(len(secret)-1, len(data)); size > 0; size-- {
			at := len(data) - size
			if at > start || at == start && len(secret) <= length {
				break
			}
			if bytes.HasPrefix(secret, data[at:]) {
				start, length = at, 0
				break
			}
		}
	}
	return start, length
}
