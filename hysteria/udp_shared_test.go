package hysteria

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-quic/internal/udpcommon"
	"github.com/sagernet/sing/common/buf"
)

func TestSharedHysteriaWire(t *testing.T) {
	data := buf.NewSize(128)
	defer data.Release()
	data.Resize(64, 0)
	_, _ = data.Write([]byte{1, 2, 3})
	m := &udpMessage{sessionID: 0x01020304, fragmentTotal: 1, host: "example.org", port: 53, data: data}
	expected := m.pack()
	defer expected.Release()
	if err := udpcommon.WithPacked(data, m.headerSize(), m.writeHeader, func(wire []byte) error {
		if !bytes.Equal(wire, expected.Bytes()) || binary.BigEndian.Uint16(wire[m.headerSize()-2:m.headerSize()]) != 3 || binary.BigEndian.Uint32(wire[:4]) != m.sessionID {
			t.Fatalf("invalid wire %x", wire)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if data.Start() != 64 || !bytes.Equal(data.Bytes(), []byte{1, 2, 3}) {
		t.Fatal("payload view not restored")
	}
}
func TestSharedHysteriaFragments(t *testing.T) {
	m := &udpMessage{sessionID: 123, fragmentTotal: 1, host: "example.org", port: 53, data: buf.As(make([]byte, 2500))}
	count, ids := 0, 0
	err := sendUDPMessage(m, func(p *udpMessage) error {
		if p == m {
			return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(m.headerSize() + 1000)}
		}
		if p.sessionID != 123 || p.packetID != 9 || p.fragmentID != uint8(count) || p.fragmentTotal != 3 || p.host != m.host || p.port != m.port {
			t.Fatal("wrong Hysteria fragment")
		}
		count++
		return nil
	}, func() uint16 { ids++; return 9 })
	if err != nil || count != 3 || ids != 1 || m.packetID != 0 {
		t.Fatalf("count=%d ids=%d err=%v", count, ids, err)
	}
}
