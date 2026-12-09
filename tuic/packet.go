package tuic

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
	sessionID     uint16
	packetID      uint16
	fragmentTotal uint8
	fragmentID    uint8
	destination   M.Socksaddr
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
		buffer.WriteByte(Version),
		buffer.WriteByte(CommandPacket),
		binary.Write(buffer, binary.BigEndian, m.sessionID),
		binary.Write(buffer, binary.BigEndian, m.packetID),
		binary.Write(buffer, binary.BigEndian, m.fragmentTotal),
		binary.Write(buffer, binary.BigEndian, m.fragmentID),
		binary.Write(buffer, binary.BigEndian, uint16(payloadLen)),
		AddressSerializer.WriteAddrPort(buffer, m.destination),
	)
}

func (m *udpMessage) pack() *buf.Buffer {
	return udpcommon.Pack(m.data, m.headerSize(), m.writeHeader)
}

func (m *udpMessage) headerSize() int {
	return 10 + AddressSerializer.AddrPortLen(m.destination)
}

func makeFragment(message *udpMessage, payload []byte, id uint16, index, total uint8) *udpMessage {
	part := allocMessage()
	*part = *message
	part.referenced = true
	part.packetID = id
	part.fragmentID = index
	part.fragmentTotal = total
	part.data = buf.As(payload)
	if index != 0 {
		part.destination = M.Socksaddr{}
	}
	return part
}

var (
	_ N.NetPacketConn    = (*udpPacketConn)(nil)
	_ N.PacketReadWaiter = (*udpPacketConn)(nil)
)

type udpPacketConn struct {
	ctx             context.Context
	cancel          context.CancelCauseFunc
	sessionID       uint16
	quicConn        *quic.Conn
	data            chan *udpMessage
	udpStream       bool
	packetId        atomic.Uint32
	closeOnce       sync.Once
	isServer        bool
	defragger       *udpDefragger
	onDestroy       func()
	readWaitOptions N.ReadWaitOptions
	readDeadline    pipe.Deadline
}

func newUDPPacketConn(ctx context.Context, quicConn *quic.Conn, udpStream bool, isServer bool, onDestroy func()) *udpPacketConn {
	ctx, cancel := context.WithCancelCause(ctx)
	return &udpPacketConn{
		ctx:          ctx,
		cancel:       cancel,
		quicConn:     quicConn,
		data:         make(chan *udpMessage, 64),
		udpStream:    udpStream,
		isServer:     isServer,
		defragger:    newUDPDefragger(),
		onDestroy:    onDestroy,
		readDeadline: pipe.MakeDeadline(),
	}
}

func (c *udpPacketConn) ReadPacket(buffer *buf.Buffer) (destination M.Socksaddr, err error) {
	select {
	case p := <-c.data:
		_, err = buffer.ReadOnceFrom(p.data)
		destination = p.destination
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
		if pkt.destination.IsDomain() {
			addr = pkt.destination
		} else {
			addr = pkt.destination.UDPAddr()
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
	if !destination.IsValid() {
		return E.New("invalid destination address")
	}
	if !destination.IsIP() && len(destination.Fqdn) > 255 {
		return E.New("fqdn too long")
	}
	message := allocMessage()
	*message = udpMessage{
		referenced:    true,
		sessionID:     c.sessionID,
		fragmentTotal: 1,
		destination:   destination,
		data:          buffer,
	}
	defer message.release()
	if c.udpStream {
		return c.writePacket(message)
	}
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
	if !destination.IsValid() {
		return 0, E.New("invalid destination address")
	}
	if !destination.IsIP() && len(destination.Fqdn) > 255 {
		return 0, E.New("fqdn too long")
	}
	message := allocMessage()
	*message = udpMessage{
		referenced:    true,
		sessionID:     c.sessionID,
		fragmentTotal: 1,
		destination:   destination,
		data:          buf.As(p),
	}
	defer message.release()
	if c.udpStream {
		err = c.writePacket(message)
	} else {
		err = sendUDPMessage(message, c.writePacket, c.nextPacketID)
	}
	if err != nil {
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
	if !c.udpStream {
		return udpcommon.WithPacked(message.data, message.headerSize(), message.writeHeader, c.quicConn.SendDatagram)
	} else {
		stream, err := c.quicConn.OpenUniStream()
		if err != nil {
			return err
		}
		stopWatch := context.AfterFunc(c.ctx, func() {
			_ = stream.SetWriteDeadline(time.Now())
		})
		buffer := message.pack()
		_, err = stream.Write(buffer.Bytes())
		buffer.Release()
		stream.Close()
		stopWatch()
		if err != nil {
			return err
		}
	}
	return nil
}

func (c *udpPacketConn) Close() error {
	c.closeOnce.Do(func() {
		c.closeWithError(os.ErrClosed)
		c.onDestroy()
	})
	return nil
}

func (c *udpPacketConn) closeWithError(err error) {
	c.cancel(err)
	if !c.isServer {
		buffer := buf.NewSize(4)
		defer buffer.Release()
		buffer.WriteByte(Version)
		buffer.WriteByte(CommandDissociate)
		binary.Write(buffer, binary.BigEndian, c.sessionID)
		sendStream, openErr := c.quicConn.OpenUniStream()
		if openErr != nil {
			return
		}
		defer sendStream.Close()
		sendStream.Write(buffer.Bytes())
	}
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

func readUDPMessage(message *udpMessage, reader io.Reader) error {
	err := binary.Read(reader, binary.BigEndian, &message.sessionID)
	if err != nil {
		return err
	}
	err = binary.Read(reader, binary.BigEndian, &message.packetID)
	if err != nil {
		return err
	}
	err = binary.Read(reader, binary.BigEndian, &message.fragmentTotal)
	if err != nil {
		return err
	}
	err = binary.Read(reader, binary.BigEndian, &message.fragmentID)
	if err != nil {
		return err
	}
	var dataLength uint16
	err = binary.Read(reader, binary.BigEndian, &dataLength)
	if err != nil {
		return err
	}
	message.destination, err = AddressSerializer.ReadAddrPort(reader)
	if err != nil {
		return err
	}
	message.data = buf.NewSize(int(dataLength))
	_, err = message.data.ReadFullFrom(reader, message.data.FreeLen())
	if err != nil {
		return err
	}
	return nil
}

func decodeUDPMessage(message *udpMessage, data []byte) error {
	reader := bytes.NewReader(data)
	err := binary.Read(reader, binary.BigEndian, &message.sessionID)
	if err != nil {
		return err
	}
	err = binary.Read(reader, binary.BigEndian, &message.packetID)
	if err != nil {
		return err
	}
	err = binary.Read(reader, binary.BigEndian, &message.fragmentTotal)
	if err != nil {
		return err
	}
	err = binary.Read(reader, binary.BigEndian, &message.fragmentID)
	if err != nil {
		return err
	}
	var dataLength uint16
	err = binary.Read(reader, binary.BigEndian, &dataLength)
	if err != nil {
		return err
	}
	message.destination, err = AddressSerializer.ReadAddrPort(reader)
	if err != nil {
		return err
	}
	if reader.Len() != int(dataLength) {
		return io.ErrUnexpectedEOF
	}
	message.data = buf.As(data[len(data)-reader.Len():])
	return nil
}
