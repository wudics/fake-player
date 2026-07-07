package steam

type protoWriter struct {
	buf []byte
}

func (w *protoWriter) varint(v uint64) {
	for v >= 0x80 {
		w.buf = append(w.buf, byte(v&0x7F|0x80))
		v >>= 7
	}
	w.buf = append(w.buf, byte(v))
}

func (w *protoWriter) int32(field int, v int32) {
	w.varint(uint64(field<<3 | 0))
	w.varint(uint64(uint32(v)))
}

func (w *protoWriter) uint32(field int, v uint32) {
	w.varint(uint64(field<<3 | 0))
	w.varint(uint64(v))
}

func (w *protoWriter) uint64(field int, v uint64) {
	w.varint(uint64(field<<3 | 0))
	w.varint(v)
}

func (w *protoWriter) bool(field int, v bool) {
	w.varint(uint64(field<<3 | 0))
	if v {
		w.varint(1)
	} else {
		w.varint(0)
	}
}

func (w *protoWriter) string_(field int, v string) {
	w.varint(uint64(field<<3 | 2))
	w.varint(uint64(len(v)))
	w.buf = append(w.buf, []byte(v)...)
}

func (w *protoWriter) bytes(field int, v []byte) {
	w.varint(uint64(field<<3 | 2))
	w.varint(uint64(len(v)))
	w.buf = append(w.buf, v...)
}

func (w *protoWriter) fixed64(field int, v uint64) {
	w.varint(uint64(field<<3 | 1))
	for i := 0; i < 8; i++ {
		w.buf = append(w.buf, byte(v))
		v >>= 8
	}
}

func (w *protoWriter) int64(field int, v int64) {
	w.fixed64(field, uint64(v))
}

type protoReader struct {
	data []byte
	off  int
}

func (r *protoReader) remaining() int {
	return len(r.data) - r.off
}

func (r *protoReader) varint() uint64 {
	var v uint64
	s := 0
	for {
		if r.off >= len(r.data) {
			return v
		}
		b := r.data[r.off]
		r.off++
		v |= uint64(b&0x7F) << s
		s += 7
		if b&0x80 == 0 {
			break
		}
	}
	return v
}

func (r *protoReader) readField() (field int, wireType int, ok bool) {
	if r.off >= len(r.data) {
		return 0, 0, false
	}
	key := r.varint()
	field = int(key >> 3)
	wireType = int(key & 7)
	return field, wireType, true
}

func (r *protoReader) skipField(wireType int) {
	if r.off >= len(r.data) {
		return
	}
	switch wireType {
	case 0:
		r.varint()
	case 1:
		if r.off+8 <= len(r.data) {
			r.off += 8
		} else {
			r.off = len(r.data)
		}
	case 2:
		length := r.varint()
		if r.off+int(length) <= len(r.data) {
			r.off += int(length)
		} else {
			r.off = len(r.data)
		}
	case 5:
		if r.off+4 <= len(r.data) {
			r.off += 4
		} else {
			r.off = len(r.data)
		}
	}
}

func (r *protoReader) string_() string {
	length := r.varint()
	if int(length) > r.remaining() {
		r.off = len(r.data)
		return ""
	}
	s := string(r.data[r.off : r.off+int(length)])
	r.off += int(length)
	return s
}

func (r *protoReader) bytes() []byte {
	length := r.varint()
	if int(length) > r.remaining() {
		r.off = len(r.data)
		return nil
	}
	b := make([]byte, length)
	copy(b, r.data[r.off:r.off+int(length)])
	r.off += int(length)
	return b
}

func (r *protoReader) int32_() int32 {
	return int32(uint32(r.varint()))
}

func (r *protoReader) uint32_() uint32 {
	return uint32(r.varint())
}

func (r *protoReader) fixed32_() uint32 {
	if r.off+4 > len(r.data) {
		r.off = len(r.data)
		return 0
	}
	v := uint32(r.data[r.off]) |
		uint32(r.data[r.off+1])<<8 |
		uint32(r.data[r.off+2])<<16 |
		uint32(r.data[r.off+3])<<24
	r.off += 4
	return v
}

func (r *protoReader) fixed64_() uint64 {
	if r.off+8 > len(r.data) {
		r.off = len(r.data)
		return 0
	}
	v := uint64(r.data[r.off]) |
		uint64(r.data[r.off+1])<<8 |
		uint64(r.data[r.off+2])<<16 |
		uint64(r.data[r.off+3])<<24 |
		uint64(r.data[r.off+4])<<32 |
		uint64(r.data[r.off+5])<<40 |
		uint64(r.data[r.off+6])<<48 |
		uint64(r.data[r.off+7])<<56
	r.off += 8
	return v
}
