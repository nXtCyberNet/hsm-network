package protocol

import (
	"fmt"
	"net"
	"sync"
)

type SecureConn struct {
	conn         net.Conn
	key          []byte
	maxFrameSize int
	readMu       sync.Mutex
	writeMu      sync.Mutex
}

func NewSecureConn(conn net.Conn, key []byte, maxFrameSize int) (*SecureConn, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("invalid key length: %d", len(key))
	}
	if maxFrameSize <= 0 {
		maxFrameSize = DefaultMaxFrame
	}

	copied := make([]byte, len(key))
	copy(copied, key)

	return &SecureConn{
		conn:         conn,
		key:          copied,
		maxFrameSize: maxFrameSize,
	}, nil
}

func (c *SecureConn) ReadFrame() (Frame, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return ReadEncryptedFrame(c.conn, c.key, c.maxFrameSize)
}

func (c *SecureConn) WriteFrame(frame Frame) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return WriteEncryptedFrame(c.conn, c.key, frame)
}

func (c *SecureConn) Close() error {
	return c.conn.Close()
}

func (c *SecureConn) RemoteAddr() net.Addr {
	return c.conn.RemoteAddr()
}
