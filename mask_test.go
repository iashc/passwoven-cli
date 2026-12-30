package main

import (
	"bytes"
	"testing"
)

func TestMask(t *testing.T) {
	for _, test := range []struct {
		passwords   []string
		input, want string
	}{
		{[]string{"secret"}, "a secret, secretsecret sec", "a ******, ************ sec"},
		{[]string{"secret"}, "secre", "secre"},
		{[]string{"secret", "secret-long"}, "secret-long secret-lon", "****** ******-lon"},
		{[]string{"aabaab"}, "aabaabaab", "******aab"},
		{[]string{"abcdef", "cdefgh"}, "xabcdegh cdefgh abcdefgh", "xabcdegh ****** ******gh"},
		{[]string{"short"}, "short", "short"},
		{nil, "text", "text"},
	} {
		for size := 1; size <= len(test.input); size++ {
			var out bytes.Buffer
			w := newMaskWriter(&out, test.passwords)
			for rest := []byte(test.input); len(rest) > 0; {
				n := min(size, len(rest))
				if _, err := w.Write(rest[:n]); err != nil {
					t.Fatal(err)
				}
				rest = rest[n:]
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if out.String() != test.want {
				t.Errorf("%q in pieces of %d: got %q, want %q", test.input, size, out.String(), test.want)
			}
		}
	}
}

func TestMaskDoesNotDelayOtherText(t *testing.T) {
	var out bytes.Buffer
	w := newMaskWriter(&out, []string{"secret"})
	_, _ = w.Write([]byte("Continue? "))
	if out.String() != "Continue? " {
		t.Errorf("got %q", out.String())
	}
}
