package hysteria

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-quic/internal/udpcommon"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

var udpMessagePool udpcommon.Pool[udpMessage]

func allocMessage() *udpMessage {
	message := udpMessagePool.Get()
	message.referenced = true
	return message
}

type udpMessage struct {
	sessionID     uint32
	packetID      uint16
	fragmentID    uint8
	fragmentTotal uint8
	host          string
	port          uint16
	data          *buf.Buffer
	referenced    bool
}

func (m *udpMessage) release() {
	if !m.referenced {
		return
	}
	udpMessagePool.Put(m)
}

func (m *udpMessage) releaseMessage() {
	m.data.Release()
	m.release()
}

func (m *udpMessage) writeHeader(buffer *buf.Buffer, payloadLen int) {
	common.Must(
		binary.Write(buffer, binary.BigEndian, m.sessionID),
		binary.Write(buffer, binary.BigEndian, uint16(len(m.host))),
		common.Error(buffer.WriteString(m.host)),
		binary.Write(buffer, binary.BigEndian, m.port),
		binary.Write(buffer, binary.BigEndian, m.packetID),
		binary.Write(buffer, binary.BigEndian, m.fragmentID),
		binary.Write(buffer, binary.BigEndian, m.fragmentTotal),
		binary.Write(buffer, binary.BigEndian, uint16(payloadLen)),
	)
}

func (m *udpMessage) pack() *buf.Buffer {
	return udpcommon.Pack(m.data, m.headerSize(), m.writeHeader)
}

func (m *udpMessage) headerSize() int {
	return 14 + len(m.host)
}

func makeFragment(message *udpMessage, payload []byte, id uint16, index, total uint8) *udpMessage {
	part := allocMessage()
	*part = *message
	part.referenced = true
	part.packetID = id
	part.fragmentID = index
	part.fragmentTotal = total
	part.data = buf.As(payload)
	return part
}

type udpPacketConn struct {
	ctx             context.Context
	cancel          context.CancelCauseFunc
	sessionID       uint32
	quicConn        *quic.Conn
	data            chan *udpMessage
	packetId        atomic.Uint32
	closeOnce       sync.Once
	defragger       *udpDefragger
	onDestroy       func()
	readWaitOptions N.ReadWaitOptions
	readDeadline    pipe.Deadline
}

func newUDPPacketConn(ctx context.Context, quicConn *quic.Conn, onDestroy func()) *udpPacketConn {
	ctx, cancel := context.WithCancelCause(ctx)
	return &udpPacketConn{
		ctx:          ctx,
		cancel:       cancel,
		quicConn:     quicConn,
		data:         make(chan *udpMessage, 64),
		defragger:    newUDPDefragger(),
		onDestroy:    onDestroy,
		readDeadline: pipe.MakeDeadline(),
	}
}

func (c *udpPacketConn) ReadPacket(buffer *buf.Buffer) (destination M.Socksaddr, err error) {
	select {
	case p := <-c.data:
		_, err = buffer.ReadOnceFrom(p.data)
		destination = M.ParseSocksaddrHostPort(p.host, p.port).Unwrap()
		p.releaseMessage()
		return
	case <-c.ctx.Done():
		return M.Socksaddr{}, io.ErrClosedPipe
	case <-c.readDeadline.Wait():
		return M.Socksaddr{}, os.ErrDeadlineExceeded
	}
}

func (c *udpPacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	select {
	case pkt := <-c.data:
		n = copy(p, pkt.data.Bytes())
		destination := M.ParseSocksaddrHostPort(pkt.host, pkt.port).Unwrap()
		if destination.IsDomain() {
			addr = destination
		} else {
			addr = destination.UDPAddr()
		}
		pkt.releaseMessage()
		return n, addr, nil
	case <-c.ctx.Done():
		return 0, nil, io.ErrClosedPipe
	case <-c.readDeadline.Wait():
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (c *udpPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	select {
	case <-c.ctx.Done():
		return net.ErrClosed
	default:
	}
	if buffer.Len() > 0xffff {
		return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 0xffff}
	}
	if !destination.IsIP() && len(destination.Fqdn) > 255 {
		return E.New("fqdn too long")
	}
	message := allocMessage()
	*message = udpMessage{
		referenced:    true,
		sessionID:     c.sessionID,
		fragmentTotal: 1,
		host:          destination.AddrString(),
		port:          destination.Port,
		data:          buffer,
	}
	defer message.release()
	return sendUDPMessage(message, c.writePacket, c.nextPacketID)
}

func (c *udpPacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	select {
	case <-c.ctx.Done():
		return 0, net.ErrClosed
	default:
	}
	if len(p) > 0xffff {
		return 0, &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 0xffff}
	}
	destination := M.SocksaddrFromNet(addr)
	if !destination.IsIP() && len(destination.Fqdn) > 255 {
		return 0, E.New("fqdn too long")
	}
	message := allocMessage()
	*message = udpMessage{
		referenced:    true,
		sessionID:     c.sessionID,
		fragmentTotal: 1,
		host:          destination.AddrString(),
		port:          destination.Port,
		data:          buf.As(p),
	}
	defer message.release()
	if err = sendUDPMessage(message, c.writePacket, c.nextPacketID); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *udpPacketConn) inputPacket(message *udpMessage) {
	udpcommon.Deliver(c.data, c.defragger.Feed(message, message.packetID, message.fragmentID, message.fragmentTotal, combineFragments), (*udpMessage).releaseMessage)
}

func (c *udpPacketConn) nextPacketID() uint16 {
	return udpcommon.NextID(&c.packetId)
}

func sendUDPMessage(message *udpMessage, send func(*udpMessage) error, nextID func() uint16) error {
	return udpcommon.Send(message, message.data.Bytes(), (*udpMessage).headerSize, send, nextID, makeFragment, (*udpMessage).releaseMessage)
}

func (c *udpPacketConn) writePacket(message *udpMessage) error {
	return udpcommon.WithPacked(message.data, message.headerSize(), message.writeHeader, c.quicConn.SendDatagram)
}

func (c *udpPacketConn) Close() error {
	c.closeWithError(os.ErrClosed)
	return nil
}

func (c *udpPacketConn) closeWithError(err error) {
	c.closeOnce.Do(func() {
		c.cancel(err)
		c.onDestroy()
	})
}

func (c *udpPacketConn) LocalAddr() net.Addr {
	return c.quicConn.LocalAddr()
}

func (c *udpPacketConn) SetDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *udpPacketConn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	return nil
}

func (c *udpPacketConn) SetWriteDeadline(t time.Time) error {
	return os.ErrInvalid
}

type udpDefragger = udpcommon.Defragger[udpMessage]

func newUDPDefragger() *udpDefragger {
	return udpcommon.NewDefragger((*udpMessage).releaseMessage)
}

func combineFragments(parts []*udpMessage) *udpMessage {
	data := udpcommon.Join(parts, func(m *udpMessage) *buf.Buffer { return m.data })
	if data == nil {
		return nil
	}
	result := allocMessage()
	*result = *parts[0]
	result.referenced = true
	result.data = data
	result.fragmentID = 0
	result.fragmentTotal = 1
	return result
}

func decodeUDPMessage(message *udpMessage, data []byte) error {
	reader := bytes.NewReader(data)
	err := binary.Read(reader, binary.BigEndian, &message.sessionID)
	if err != nil {
		return err
	}
	var hostLen uint16
	err = binary.Read(reader, binary.BigEndian, &hostLen)
	if err != nil {
		return err
	}
	hostBytes := make([]byte, hostLen)
	_, err = io.ReadFull(reader, hostBytes)
	if err != nil {
		return err
	}
	message.host = string(hostBytes)
	if len(message.host) > 255 {
		return E.New("fqdn too long")
	}
	err = binary.Read(reader, binary.BigEndian, &message.port)
	if err != nil {
		return err
	}
	err = binary.Read(reader, binary.BigEndian, &message.packetID)
	if err != nil {
		return err
	}
	err = binary.Read(reader, binary.BigEndian, &message.fragmentID)
	if err != nil {
		return err
	}
	err = binary.Read(reader, binary.BigEndian, &message.fragmentTotal)
	if err != nil {
		return err
	}
	var dataLen uint16
	err = binary.Read(reader, binary.BigEndian, &dataLen)
	if err != nil {
		return err
	}
	if reader.Len() != int(dataLen) {
		return E.New("invalid data length")
	}
	message.data = buf.As(data[len(data)-reader.Len():])
	return nil
}
