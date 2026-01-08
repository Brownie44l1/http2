package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
)

// Frame size constants
const (
	DefaultMaxFrameSize uint32 = 16384  // 16KB default
	MaxFrameSizeLimit   uint32 = 16777215 // 2^24 - 1 (max that fits in 24 bits)
	FrameHeaderSize     int    = 9
)

// Frame type constants
const (
	FrameData         uint8 = 0x0
	FrameHeaders      uint8 = 0x1
	FramePriority     uint8 = 0x2
	FrameRSTStream    uint8 = 0x3
	FrameSettings     uint8 = 0x4
	FramePushPromise  uint8 = 0x5
	FramePing         uint8 = 0x6
	FrameGoAway       uint8 = 0x7
	FrameWindowUpdate uint8 = 0x8
	FrameContinuation uint8 = 0x9
)

// Frame flags
const (
	FlagDataEndStream     uint8 = 0x01
	FlagDataPadded        uint8 = 0x08
	FlagHeadersEndStream  uint8 = 0x01
	FlagHeadersEndHeaders uint8 = 0x04
	FlagHeadersPadded     uint8 = 0x08
	FlagHeadersPriority   uint8 = 0x20
	FlagSettingsAck       uint8 = 0x01
	FlagPingAck           uint8 = 0x01
)

// Error codes
const (
	ErrCodeNo                 uint32 = 0x0
	ErrCodeProtocol           uint32 = 0x1
	ErrCodeInternal           uint32 = 0x2
	ErrCodeFlowControl        uint32 = 0x3
	ErrCodeSettingsTimeout    uint32 = 0x4
	ErrCodeStreamClosed       uint32 = 0x5
	ErrCodeFrameSize          uint32 = 0x6
	ErrCodeRefusedStream      uint32 = 0x7
	ErrCodeCancel             uint32 = 0x8
	ErrCodeCompression        uint32 = 0x9
	ErrCodeConnect            uint32 = 0xa
	ErrCodeEnhanceYourCalm    uint32 = 0xb
	ErrCodeInadequateSecurity uint32 = 0xc
	ErrCodeHTTP11Required     uint32 = 0xd
)

// FrameHeader represents the 9-byte HTTP/2 frame header
type FrameHeader struct {
	Length   uint32
	Type     uint8
	Flags    uint8
	StreamID uint32
}

// String provides human-readable frame header
func (h FrameHeader) String() string {
	return fmt.Sprintf("[%s stream=%d len=%d flags=0x%02x]",
		FrameTypeName(h.Type), h.StreamID, h.Length, h.Flags)
}

// HasFlag checks if a specific flag is set
func (h FrameHeader) HasFlag(flag uint8) bool {
	return h.Flags&flag != 0
}

// FrameTypeName returns the name of a frame type
func FrameTypeName(t uint8) string {
	switch t {
	case FrameData:
		return "DATA"
	case FrameHeaders:
		return "HEADERS"
	case FramePriority:
		return "PRIORITY"
	case FrameRSTStream:
		return "RST_STREAM"
	case FrameSettings:
		return "SETTINGS"
	case FramePushPromise:
		return "PUSH_PROMISE"
	case FramePing:
		return "PING"
	case FrameGoAway:
		return "GOAWAY"
	case FrameWindowUpdate:
		return "WINDOW_UPDATE"
	case FrameContinuation:
		return "CONTINUATION"
	default:
		return fmt.Sprintf("UNKNOWN(0x%x)", t)
	}
}

// ReadFrameHeader reads a 9-byte frame header from the reader
func ReadFrameHeader(r io.Reader) (*FrameHeader, error) {
	var buf [FrameHeaderSize]byte

	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return nil, err
	}

	// Parse length (24 bits, big-endian)
	length := uint32(buf[0])<<16 | uint32(buf[1])<<8 | uint32(buf[2])

	// Parse type (8 bits)
	frameType := buf[3]

	// Parse flags (8 bits)
	flags := buf[4]

	// Parse stream ID (31 bits, big-endian, mask reserved bit)
	streamID := binary.BigEndian.Uint32(buf[5:9]) & 0x7FFFFFFF

	h := &FrameHeader{
		Length:   length,
		Type:     frameType,
		Flags:    flags,
		StreamID: streamID,
	}

	return h, nil
}

// WriteFrameHeader writes a frame header to the writer
func WriteFrameHeader(w io.Writer, h *FrameHeader) error {
	var buf [FrameHeaderSize]byte

	// Validate length
	if h.Length > MaxFrameSizeLimit {
		return fmt.Errorf("frame length %d exceeds maximum %d", h.Length, MaxFrameSizeLimit)
	}

	// Write length (24 bits, big-endian)
	buf[0] = byte(h.Length >> 16)
	buf[1] = byte(h.Length >> 8)
	buf[2] = byte(h.Length)

	// Write type
	buf[3] = h.Type

	// Write flags
	buf[4] = h.Flags

	// Write stream ID (mask reserved bit)
	streamID := h.StreamID & 0x7FFFFFFF
	binary.BigEndian.PutUint32(buf[5:9], streamID)

	_, err := w.Write(buf[:])
	return err
}

// RawFrame represents a frame with unparsed payload
type RawFrame struct {
	Header  FrameHeader
	Payload []byte
}

// ReadFrame reads a complete frame from the reader
func ReadFrame(r io.Reader, maxFrameSize uint32) (*RawFrame, error) {
	// Read header
	h, err := ReadFrameHeader(r)
	if err != nil {
		return nil, fmt.Errorf("reading frame header: %w", err)
	}

	// Validate frame size
	if h.Length > maxFrameSize {
		return nil, fmt.Errorf("frame size %d exceeds maximum %d", h.Length, maxFrameSize)
	}

	// Validate frame header
	if err := ValidateFrameHeader(h); err != nil {
		return nil, fmt.Errorf("invalid frame: %w", err)
	}

	// Read payload
	payload := make([]byte, h.Length)
	if h.Length > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, fmt.Errorf("reading frame payload: %w", err)
		}
	}

	return &RawFrame{
		Header:  *h,
		Payload: payload,
	}, nil
}

// ValidateFrameHeader validates the frame header
func ValidateFrameHeader(h *FrameHeader) error {
	// Check stream ID requirements based on frame type
	switch h.Type {
	case FrameSettings, FramePing, FrameGoAway:
		// These frames MUST be on stream 0
		if h.StreamID != 0 {
			return fmt.Errorf("%s frame must have stream ID 0, got %d",
				FrameTypeName(h.Type), h.StreamID)
		}

	case FrameData, FrameHeaders, FramePriority, FrameRSTStream,
		FramePushPromise, FrameContinuation:
		// These frames MUST NOT be on stream 0
		if h.StreamID == 0 {
			return fmt.Errorf("%s frame must have non-zero stream ID",
				FrameTypeName(h.Type))
		}

	case FrameWindowUpdate:
		// WINDOW_UPDATE can be on stream 0 (connection-level) or stream-level
		// No restriction needed

	default:
		// Unknown frame types are allowed (just ignored)
	}

	return nil
}

// PingFrame represents a PING frame
type PingFrame struct {
	Ack  bool
	Data [8]byte
}

// ParsePingFrame parses a PING frame from a raw frame
func ParsePingFrame(f *RawFrame) (*PingFrame, error) {
	if f.Header.Type != FramePing {
		return nil, errors.New("not a PING frame")
	}

	if f.Header.Length != 8 {
		return nil, fmt.Errorf("PING frame must be 8 bytes, got %d", f.Header.Length)
	}

	var data [8]byte
	copy(data[:], f.Payload)

	return &PingFrame{
		Ack:  f.Header.HasFlag(FlagPingAck),
		Data: data,
	}, nil
}

// SerializePingFrame serializes a PING frame to bytes
func SerializePingFrame(f *PingFrame) []byte {
	var flags uint8
	if f.Ack {
		flags = FlagPingAck
	}

	h := FrameHeader{
		Length:   8,
		Type:     FramePing,
		Flags:    flags,
		StreamID: 0,
	}

	buf := make([]byte, 0, FrameHeaderSize+8)

	// Write header
	buf = append(buf,
		byte(h.Length>>16),
		byte(h.Length>>8),
		byte(h.Length),
		h.Type,
		h.Flags,
		0, 0, 0, 0, // Stream ID = 0
	)

	// Write data
	buf = append(buf, f.Data[:]...)

	return buf
}

// SettingsFrame represents a SETTINGS frame
type SettingsFrame struct {
	Ack      bool
	Settings map[uint16]uint32
}

// ParseSettingsFrame parses a SETTINGS frame
func ParseSettingsFrame(f *RawFrame) (*SettingsFrame, error) {
	if f.Header.Type != FrameSettings {
		return nil, errors.New("not a SETTINGS frame")
	}

	sf := &SettingsFrame{
		Ack:      f.Header.HasFlag(FlagSettingsAck),
		Settings: make(map[uint16]uint32),
	}

	// ACK frames must have empty payload
	if sf.Ack {
		if f.Header.Length != 0 {
			return nil, errors.New("SETTINGS ACK frame must have empty payload")
		}
		return sf, nil
	}

	// Each setting is 6 bytes
	if f.Header.Length%6 != 0 {
		return nil, fmt.Errorf("SETTINGS payload must be multiple of 6 bytes, got %d", f.Header.Length)
	}

	// Parse settings
	for i := 0; i < len(f.Payload); i += 6 {
		id := binary.BigEndian.Uint16(f.Payload[i : i+2])
		value := binary.BigEndian.Uint32(f.Payload[i+2 : i+6])
		sf.Settings[id] = value
	}

	return sf, nil
}

// SerializeSettingsFrame serializes a SETTINGS frame
func SerializeSettingsFrame(f *SettingsFrame) []byte {
	var flags uint8
	if f.Ack {
		flags = FlagSettingsAck
	}

	payloadLen := uint32(len(f.Settings) * 6)

	h := FrameHeader{
		Length:   payloadLen,
		Type:     FrameSettings,
		Flags:    flags,
		StreamID: 0,
	}

	buf := make([]byte, 0, FrameHeaderSize+int(payloadLen))

	// Write header
	buf = append(buf,
		byte(h.Length>>16),
		byte(h.Length>>8),
		byte(h.Length),
		h.Type,
		h.Flags,
		0, 0, 0, 0,
	)

	// Write settings
	for id, value := range f.Settings {
		var settingBuf [6]byte
		binary.BigEndian.PutUint16(settingBuf[0:2], id)
		binary.BigEndian.PutUint32(settingBuf[2:6], value)
		buf = append(buf, settingBuf[:]...)
	}

	return buf
}

// FrameHandler handles incoming frames
type FrameHandler struct {
	conn         net.Conn
	maxFrameSize uint32
}

// NewFrameHandler creates a new frame handler
func NewFrameHandler(conn net.Conn) *FrameHandler {
	return &FrameHandler{
		conn:         conn,
		maxFrameSize: DefaultMaxFrameSize,
	}
}

// HandleFrame processes a single frame
func (fh *FrameHandler) HandleFrame(f *RawFrame) error {
	switch f.Header.Type {
	case FrameData:
		return fh.handleData(f)
	case FrameSettings:
		return fh.handleSettings(f)
	case FramePing:
		return fh.handlePing(f)
	case FrameWindowUpdate:
		return fh.handleWindowUpdate(f)
	case FrameHeaders:
		return fh.handleHeaders(f)
	default:
		// Unknown frame types are ignored per spec
		fmt.Printf("Ignoring unknown frame type: 0x%x\n", f.Header.Type)
		return nil
	}
}

func (fh *FrameHandler) handleData(f *RawFrame) error {
	fmt.Printf("DATA frame: stream=%d len=%d endstream=%v\n",
		f.Header.StreamID, len(f.Payload), f.Header.HasFlag(FlagDataEndStream))
	return nil
}

func (fh *FrameHandler) handleSettings(f *RawFrame) error {
	settings, err := ParseSettingsFrame(f)
	if err != nil {
		return err
	}

	if settings.Ack {
		fmt.Println("Received SETTINGS ACK")
		return nil
	}

	fmt.Println("Received SETTINGS:")
	for id, value := range settings.Settings {
		fmt.Printf("  Setting 0x%x = %d\n", id, value)
		
		// Update max frame size if received
		if id == 0x5 { // SETTINGS_MAX_FRAME_SIZE
			if value < DefaultMaxFrameSize || value > MaxFrameSizeLimit {
				return fmt.Errorf("invalid SETTINGS_MAX_FRAME_SIZE: %d", value)
			}
			fh.maxFrameSize = value
		}
	}

	// Send ACK
	ack := &SettingsFrame{Ack: true}
	if _, err := fh.conn.Write(SerializeSettingsFrame(ack)); err != nil {
		return fmt.Errorf("writing SETTINGS ACK: %w", err)
	}
	fmt.Println("Sent SETTINGS ACK")

	return nil
}

func (fh *FrameHandler) handlePing(f *RawFrame) error {
	ping, err := ParsePingFrame(f)
	if err != nil {
		return err
	}

	if ping.Ack {
		fmt.Printf("Received PING ACK: % x\n", ping.Data)
		return nil
	}

	fmt.Printf("Received PING: % x\n", ping.Data)

	// Send PING ACK
	resp := &PingFrame{
		Ack:  true,
		Data: ping.Data,
	}
	if _, err := fh.conn.Write(SerializePingFrame(resp)); err != nil {
		return fmt.Errorf("writing PING ACK: %w", err)
	}
	fmt.Println("Sent PING ACK")

	return nil
}

func (fh *FrameHandler) handleWindowUpdate(f *RawFrame) error {
	if f.Header.Length != 4 {
		return fmt.Errorf("WINDOW_UPDATE must be 4 bytes, got %d", f.Header.Length)
	}

	increment := binary.BigEndian.Uint32(f.Payload) & 0x7FFFFFFF
	if increment == 0 {
		return errors.New("WINDOW_UPDATE increment must not be zero")
	}

	fmt.Printf("WINDOW_UPDATE: stream=%d increment=%d\n", f.Header.StreamID, increment)
	return nil
}

func (fh *FrameHandler) handleHeaders(f *RawFrame) error {
	fmt.Printf("HEADERS frame: stream=%d len=%d endstream=%v endheaders=%v\n",
		f.Header.StreamID, len(f.Payload),
		f.Header.HasFlag(FlagHeadersEndStream),
		f.Header.HasFlag(FlagHeadersEndHeaders))
	return nil
}

// FrameLoop reads and processes frames continuously
func (fh *FrameHandler) FrameLoop() error {
	for {
		frame, err := ReadFrame(fh.conn, fh.maxFrameSize)
		if err != nil {
			if err == io.EOF {
				fmt.Println("Connection closed")
				return nil
			}
			return fmt.Errorf("reading frame: %w", err)
		}

		fmt.Printf("Received %s\n", frame.Header)

		if err := fh.HandleFrame(frame); err != nil {
			return fmt.Errorf("handling frame: %w", err)
		}
	}
}

func main() {
	fmt.Printf("=== HTTP/2 Frame Parser Test ===\n")

	// Test 1: Parse a DATA frame
	dataFrame := []byte{
		0x00, 0x00, 0x05, // Length: 5
		0x00,                   // Type: DATA
		0x01,                   // Flags: END_STREAM
		0x00, 0x00, 0x00, 0x03, // Stream ID: 3
		'H', 'e', 'l', 'l', 'o', // Payload
	}

	fmt.Println("Test 1: Parsing DATA frame")
	reader := bytes.NewReader(dataFrame)
	frame, err := ReadFrame(reader, DefaultMaxFrameSize)
	if err != nil {
		panic(err)
	}
	fmt.Printf("  %s\n", frame.Header)
	fmt.Printf("  Payload: %q\n", frame.Payload)
	fmt.Printf("  END_STREAM: %v\n\n", frame.Header.HasFlag(FlagDataEndStream))

	// Test 2: Create and serialize a PING frame
	fmt.Println("Test 2: Creating PING frame")
	ping := &PingFrame{
		Ack:  false,
		Data: [8]byte{1, 2, 3, 4, 5, 6, 7, 8},
	}
	pingBytes := SerializePingFrame(ping)
	fmt.Printf("  Serialized: % x\n", pingBytes)

	// Parse it back
	pingReader := bytes.NewReader(pingBytes)
	pingFrame, err := ReadFrame(pingReader, DefaultMaxFrameSize)
	if err != nil {
		panic(err)
	}
	parsedPing, err := ParsePingFrame(pingFrame)
	if err != nil {
		panic(err)
	}
	fmt.Printf("  Parsed back: Ack=%v Data=% x\n\n", parsedPing.Ack, parsedPing.Data)

	// Test 3: Create SETTINGS frame
	fmt.Println("Test 3: Creating SETTINGS frame")
	settings := &SettingsFrame{
		Ack: false,
		Settings: map[uint16]uint32{
			0x1: 4096,  // HEADER_TABLE_SIZE
			0x3: 100,   // MAX_CONCURRENT_STREAMS
			0x4: 65535, // INITIAL_WINDOW_SIZE
		},
	}
	settingsBytes := SerializeSettingsFrame(settings)
	fmt.Printf("  : % x\n", settingsBytes)

	// Parse it backSerialized
	settingsReader := bytes.NewReader(settingsBytes)
	settingsFrame, err := ReadFrame(settingsReader, DefaultMaxFrameSize)
	if err != nil {
		panic(err)
	}
	parsedSettings, err := ParseSettingsFrame(settingsFrame)
	if err != nil {
		panic(err)
	}
	fmt.Printf("  Parsed back: Ack=%v Settings=%v\n", parsedSettings.Ack, parsedSettings.Settings)
}