package piv

import "encoding/binary"

// BER-TLV as the PIV application uses it: a tag of one byte, or two when the low five bits of the first are set; a length of one byte
// below 0x80, or 0x81 and one byte, or 0x82 and two.

func tlv(tag uint32, values ...[]byte) []byte {
	n := 0
	for _, v := range values {
		n += len(v)
	}
	var out []byte
	if tag > 0xFF {
		out = binary.BigEndian.AppendUint16(out, uint16(tag)) //nolint:gosec // a tag of the PIV application is two octets at most
	} else {
		out = append(out, byte(tag))
	}
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	for _, v := range values {
		out = append(out, v...)
	}
	return out
}

// readTLV reads the first data object of b; ok is false when b does not hold a whole one.
func readTLV(b []byte) (tag uint32, value, rest []byte, ok bool) {
	if len(b) < 2 {
		return 0, nil, nil, false
	}
	tag, i := uint32(b[0]), 1
	if b[0]&0x1F == 0x1F {
		tag, i = tag<<8|uint32(b[1]), 2
		if b[1]&0x80 != 0 {
			return 0, nil, nil, false // tags of three bytes are none of the PIV application's
		}
	}
	if i >= len(b) {
		return 0, nil, nil, false
	}
	n := 0
	switch l := b[i]; {
	case l < 0x80:
		n, i = int(l), i+1
	case l == 0x81 && i+1 < len(b):
		n, i = int(b[i+1]), i+2
	case l == 0x82 && i+2 < len(b):
		n, i = int(b[i+1])<<8|int(b[i+2]), i+3
	default:
		return 0, nil, nil, false
	}
	if len(b)-i < n {
		return 0, nil, nil, false
	}
	return tag, b[i : i+n], b[i+n:], true
}

// readAll reads a sequence of data objects with tags of one byte, each once.
func readAll(b []byte) (map[byte][]byte, error) {
	out := map[byte][]byte{}
	for len(b) > 0 {
		t, v, rest, ok := readTLV(b)
		if !ok || t > 0xFF {
			return nil, ErrMalformed
		}
		if _, dup := out[byte(t)]; dup {
			return nil, ErrMalformed
		}
		out[byte(t)] = v
		b = rest
	}
	return out, nil
}

// readOne reads one template of the tag and the data objects inside it.
func readOne(b []byte, tag uint32) (map[byte][]byte, error) {
	t, v, rest, ok := readTLV(b)
	if !ok || t != tag || len(rest) != 0 {
		return nil, ErrMalformed
	}
	return readAll(v)
}
