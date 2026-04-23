package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
)

const (
	LengthPrefixBytes = 4
	HeaderBytes       = 5
	NonceSize         = 12
	DefaultMaxFrame   = 1024 * 1024
)

type Frame struct {
	Kind     uint8
	StreamID uint32
	Payload  []byte
}

func WritePlainFrame(w io.Writer, kind uint8, streamID uint32, payload []byte) error {
	bodyLen := HeaderBytes + len(payload)
	buf := make([]byte, LengthPrefixBytes+bodyLen)
	binary.BigEndian.PutUint32(buf[:LengthPrefixBytes], uint32(bodyLen))
	buf[LengthPrefixBytes] = kind
	binary.BigEndian.PutUint32(buf[LengthPrefixBytes+1:LengthPrefixBytes+HeaderBytes], streamID)
	copy(buf[LengthPrefixBytes+HeaderBytes:], payload)
	_, err := w.Write(buf)
	if err != nil {
		return fmt.Errorf("write plain frame: %w", err)
	}
	return nil
}

func ReadPlainFrame(r io.Reader, maxFrameSize int) (Frame, error) {
	if maxFrameSize <= 0 {
		maxFrameSize = DefaultMaxFrame
	}

	var lengthBuf [LengthPrefixBytes]byte
	if _, err := io.ReadFull(r, lengthBuf[:]); err != nil {
		return Frame{}, fmt.Errorf("read plain frame length: %w", err)
	}

	length := int(binary.BigEndian.Uint32(lengthBuf[:]))
	if length < HeaderBytes || length > maxFrameSize {
		return Frame{}, fmt.Errorf("invalid plain frame length: %d", length)
	}

	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return Frame{}, fmt.Errorf("read plain frame body: %w", err)
	}

	frame := Frame{
		Kind:     body[0],
		StreamID: binary.BigEndian.Uint32(body[1:HeaderBytes]),
		Payload:  make([]byte, len(body[HeaderBytes:])),
	}
	copy(frame.Payload, body[HeaderBytes:])

	return frame, nil
}

func WriteEncryptedFrame(w io.Writer, key []byte, frame Frame) error {
	if len(key) != 32 {
		return fmt.Errorf("invalid AES-256 key size: %d", len(key))
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return fmt.Errorf("create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("create gcm: %w", err)
	}

	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("generate nonce: %w", err)
	}

	aad := make([]byte, HeaderBytes)
	aad[0] = frame.Kind
	binary.BigEndian.PutUint32(aad[1:], frame.StreamID)

	ciphertext := gcm.Seal(nil, nonce, frame.Payload, aad)
	bodyLen := HeaderBytes + NonceSize + len(ciphertext)

	buf := make([]byte, LengthPrefixBytes+bodyLen)
	binary.BigEndian.PutUint32(buf[:LengthPrefixBytes], uint32(bodyLen))
	buf[LengthPrefixBytes] = frame.Kind
	binary.BigEndian.PutUint32(buf[LengthPrefixBytes+1:LengthPrefixBytes+HeaderBytes], frame.StreamID)
	copy(buf[LengthPrefixBytes+HeaderBytes:], nonce)
	copy(buf[LengthPrefixBytes+HeaderBytes+NonceSize:], ciphertext)

	_, err = w.Write(buf)
	if err != nil {
		return fmt.Errorf("write encrypted frame: %w", err)
	}
	return nil
}

func ReadEncryptedFrame(r io.Reader, key []byte, maxFrameSize int) (Frame, error) {
	if len(key) != 32 {
		return Frame{}, fmt.Errorf("invalid AES-256 key size: %d", len(key))
	}
	if maxFrameSize <= 0 {
		maxFrameSize = DefaultMaxFrame
	}

	var lengthBuf [LengthPrefixBytes]byte
	if _, err := io.ReadFull(r, lengthBuf[:]); err != nil {
		return Frame{}, fmt.Errorf("read encrypted frame length: %w", err)
	}

	length := int(binary.BigEndian.Uint32(lengthBuf[:]))
	minLen := HeaderBytes + NonceSize + 16
	if length < minLen || length > maxFrameSize {
		return Frame{}, fmt.Errorf("invalid encrypted frame length: %d", length)
	}

	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return Frame{}, fmt.Errorf("read encrypted frame body: %w", err)
	}

	kind := body[0]
	streamID := binary.BigEndian.Uint32(body[1:HeaderBytes])
	nonce := body[HeaderBytes : HeaderBytes+NonceSize]
	ciphertext := body[HeaderBytes+NonceSize:]

	block, err := aes.NewCipher(key)
	if err != nil {
		return Frame{}, fmt.Errorf("create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return Frame{}, fmt.Errorf("create gcm: %w", err)
	}

	aad := make([]byte, HeaderBytes)
	aad[0] = kind
	binary.BigEndian.PutUint32(aad[1:], streamID)

	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return Frame{}, fmt.Errorf("decrypt frame: %w", err)
	}

	frame := Frame{
		Kind:     kind,
		StreamID: streamID,
		Payload:  make([]byte, len(plaintext)),
	}
	copy(frame.Payload, plaintext)
	return frame, nil
}
