package goldsource

import (
	"bytes"
	"testing"
)

func TestMunge2Unmunge2(t *testing.T) {
	for _, seq := range []byte{0, 1, 2, 0x55, 0xFF} {
		original := []byte("Hello World! This is a test message for munge2.")
		// Pad to 16 bytes minimum
		for len(original) < 16 {
			original = append(original, 0x01)
		}

		data := make([]byte, len(original))
		copy(data, original)

		munged := munge2(data, seq)
		if bytes.Equal(munged, original) {
			t.Errorf("seq=%d: munge2 did not change data", seq)
		}

		unmunged := unMunge2(munged, seq)
		if !bytes.Equal(unmunged, original) {
			t.Errorf("seq=%d: unmunge2 did not restore original\ngot:  %x\nwant: %x", seq, unmunged, original)
		}
	}
}

func TestMunge2Unmunge2VariousSizes(t *testing.T) {
	for size := 8; size <= 256; size += 4 {
		original := make([]byte, size)
		for i := range original {
			original[i] = byte(i + size)
		}

		data := make([]byte, len(original))
		copy(data, original)

		munged := munge2(data, 0x42)
		unmunged := unMunge2(munged, 0x42)
		if !bytes.Equal(unmunged, original) {
			t.Errorf("size=%d: roundtrip failed", size)
		}
	}
}
