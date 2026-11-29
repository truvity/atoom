package usbccidtest

import "encoding/binary"

// Spec holds the knobs of the descriptors of a simulated device, and two options of its pipes. The zero Spec is a usual composite
// security key: two HID interfaces (0 and 1) and one CCID interface (2) at extended APDU level, with made-up ids that belong to no
// real device. Every zero field means its default; a Spec is raw, so a value that the reader must refuse (a message length below 271,
// a packet size of 100) is built as given.
type Spec struct {
	// VendorID and ProductID are the USB ids of the device descriptor. Zero means 0x7777 and 0x0001 (made up).
	VendorID, ProductID uint16

	// Interface is the number of the CCID interface. Zero means 2, so the CCID interface cannot be number 0; the two HID interfaces
	// are 0 and 1 whatever it is, and it must not be one of those.
	Interface uint8

	// BulkOut, BulkIn and InterruptIn are the endpoint addresses of the CCID interface (the direction bit is part of an IN
	// address). Zero means 0x02, 0x82 and 0x83. The two HID interfaces use 0x81 and 0x84, which a Spec must not take.
	BulkOut, BulkIn, InterruptIn uint8

	// PacketSize is wMaxPacketSize of both bulk endpoints. Zero means 64.
	PacketSize uint16

	// MaxMessageLength is dwMaxCCIDMessageLength of the class descriptor, and the size of the largest message the simulator takes
	// or sends. Zero means 271. It is at least MinMessageLength (43): NewDevice panics for less, because such a device could not send
	// its header with the longest answer to reset (33 bytes) or a block of a response with one byte of data. Between 43 and 270 it
	// builds a device that the real reader refuses at Open (it wants 271), for a test of the raw Port.
	MaxMessageLength uint32

	// ShortAPDU makes the device a reader at short APDU level (dwFeatures 0x000204B6), with no chain of any kind. The default is
	// extended APDU level (0x000404B6).
	ShortAPDU bool

	// NoZLP switches off the empty packet that follows a message whose length is a multiple of the packet size. The default sends it,
	// as a usual reader does (the CCID specification lets a reader end such a message either way).
	NoZLP bool

	// DueAtDeadlineTimesOut makes a message that is due exactly at the deadline of a BulkIn call time out. The default delivers it
	// (a message due at the deadline is inside the window). The two settings exist for the tests of an edge.
	DueAtDeadlineTimesOut bool
}

// MinMessageLength is the smallest Spec.MaxMessageLength that NewDevice takes: the 10-byte header and the longest answer to reset
// of a card (33 bytes, ISO/IEC 7816-3). It also leaves room for at least one byte of data in every block of a response.
const MinMessageLength = headerLen + maxATR

// The values the zero Spec stands for.
const (
	defaultVendorID         = 0x7777
	defaultProductID        = 0x0001
	defaultInterface        = 2
	defaultBulkOut          = 0x02
	defaultBulkIn           = 0x82
	defaultInterruptIn      = 0x83
	defaultPacketSize       = 64
	defaultMaxMessageLength = 271

	hidInterruptIn0 = 0x81
	hidInterruptIn1 = 0x84

	// dwFeatures: automatic parameters, clock, baud rate, PPS and IFSD, and the exchange level (CCID 1.1, table 5.1-1).
	featuresExtended = 0x000404B6
	featuresShort    = 0x000204B6
)

// filled returns the Spec with every zero field replaced by its default.
func (s Spec) filled() Spec {
	if s.VendorID == 0 {
		s.VendorID = defaultVendorID
	}
	if s.ProductID == 0 {
		s.ProductID = defaultProductID
	}
	if s.Interface == 0 {
		s.Interface = defaultInterface
	}
	if s.BulkOut == 0 {
		s.BulkOut = defaultBulkOut
	}
	if s.BulkIn == 0 {
		s.BulkIn = defaultBulkIn
	}
	if s.InterruptIn == 0 {
		s.InterruptIn = defaultInterruptIn
	}
	if s.PacketSize == 0 {
		s.PacketSize = defaultPacketSize
	}
	if s.MaxMessageLength == 0 {
		s.MaxMessageLength = defaultMaxMessageLength
	}
	return s
}

// features is dwFeatures of the class descriptor.
func (s Spec) features() uint32 {
	if s.ShortAPDU {
		return featuresShort
	}
	return featuresExtended
}

// descriptors builds the raw descriptors of a filled Spec: the 18-byte device descriptor, then the one configuration with two HID
// interfaces and the CCID interface, which holds the 54-byte class descriptor (CCID 1.1, table 5.1-1), the interrupt IN endpoint and
// the two bulk endpoints.
func (s Spec) descriptors() []byte {
	dev := []byte{18, 0x01, 0x00, 0x02, 0, 0, 0, 64}
	dev = binary.LittleEndian.AppendUint16(dev, s.VendorID)
	dev = binary.LittleEndian.AppendUint16(dev, s.ProductID)
	dev = append(dev, 0x00, 0x01, 0, 0, 0, 1) // bcdDevice 1.00, no strings, one configuration

	hid := func(number, endpoint byte) []byte {
		return []byte{
			9, 0x04, number, 0, 1, 0x03, 0, 0, 0, // interface: class HID, one endpoint
			9, 0x21, 0x11, 0x01, 0, 1, 0x22, 0x40, 0, // HID class descriptor, one report descriptor of 64 bytes
			7, 0x05, endpoint, 0x03, 8, 0, 8, // interrupt IN, 8 bytes, every 8 ms
		}
	}

	class := make([]byte, 54)
	class[0], class[1] = 54, 0x21
	binary.LittleEndian.PutUint16(class[2:], 0x0110)     // bcdCCID 1.10
	class[4] = 0                                         // bMaxSlotIndex: one slot
	class[5] = 0x07                                      // bVoltageSupport: 5 V, 3 V and 1.8 V
	binary.LittleEndian.PutUint32(class[6:], 0x00000003) // dwProtocols: T=0 and T=1
	binary.LittleEndian.PutUint32(class[10:], 4000)      // dwDefaultClock (kHz)
	binary.LittleEndian.PutUint32(class[14:], 4000)      // dwMaximumClock
	binary.LittleEndian.PutUint32(class[19:], 10752)     // dwDataRate (bit/s)
	binary.LittleEndian.PutUint32(class[23:], 344086)    // dwMaxDataRate
	binary.LittleEndian.PutUint32(class[28:], 254)       // dwMaxIFSD
	binary.LittleEndian.PutUint32(class[40:], s.features())
	binary.LittleEndian.PutUint32(class[44:], s.MaxMessageLength)
	class[48], class[49] = 0xFF, 0xFF // bClassGetResponse, bClassEnvelope: the class of the command
	class[53] = 1                     // bMaxCCIDBusySlots

	ccid := []byte{9, 0x04, s.Interface, 0, 3, usbClassCCID, 0, 0, 0}
	ccid = append(ccid, class...)
	ccid = append(ccid, 7, 0x05, s.InterruptIn, 0x03, 8, 0, 16)
	for _, ep := range []byte{s.BulkOut, s.BulkIn} {
		ccid = append(ccid, 7, 0x05, ep, 0x02)
		ccid = binary.LittleEndian.AppendUint16(ccid, s.PacketSize)
		ccid = append(ccid, 0)
	}

	body := append(hid(0, hidInterruptIn0), hid(1, hidInterruptIn1)...)
	body = append(body, ccid...)
	cfg := []byte{9, 0x02, 0, 0, 3, 1, 0, 0x80, 50}
	binary.LittleEndian.PutUint16(cfg[2:], uint16(len(cfg)+len(body))) //nolint:gosec // a few hundred bytes
	return append(append(dev, cfg...), body...)
}
