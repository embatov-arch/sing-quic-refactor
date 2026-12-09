package tuic

import (
	"bytes"
	"context"
	"fmt"
	"testing"

	"github.com/sagernet/sing-quic/internal/udpcommon"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

func TestUDPBufferReuse(t *testing.T) {
	payload := bytes.Repeat([]byte{0xab}, 1200)

	m := udpMessage{
		sessionID:     1,
		fragmentTotal: 1,
		data:          buf.As(payload),
		destination:   M.ParseSocksaddr("203.0.113.1:443"),
	}

	packet := udpcommon.Pack(
		m.data, m.headerSize(), m.writeHeader,
	)
	defer packet.Release()
	defer m.data.Release()

	wire := bytes.Clone(packet.Bytes())
	wire = wire[2:]

	expected := M.ParseSocksaddr("203.0.113.1:443")

	for _, options := range []N.ReadWaitOptions{
		{},
		{FrontHeadroom: 8},
		{FrontHeadroom: 128},
		{RearHeadroom: 16},
		{FrontHeadroom: 128, RearHeadroom: 16},
	} {
		for _, batch := range []bool{false, true} {
			name := fmt.Sprintf(
				"front=%d/rear=%d/batch=%v",
				options.FrontHeadroom,
				options.RearHeadroom,
				batch,
			)

			t.Run(name, func(t *testing.T) {
				conn := &udpPacketConn{
					ctx:          context.Background(),
					data:         make(chan *udpMessage, 4),
					readDeadline: pipe.MakeDeadline(),
				}

				decoded := allocMessage()

				if err := decodeUDPMessage(
					decoded, bytes.Clone(wire),
				); err != nil {
					t.Fatal(err)
				}

				original := decoded.data

				if original.Start() < 8 {
					t.Fatal("received header space discarded")
				}

				reuse := original.Start() >= options.FrontHeadroom &&
					original.FreeLen() >= options.RearHeadroom

				conn.data <- decoded

				var result *buf.Buffer
				var destination M.Socksaddr

				if batch {
					reader, ok := conn.CreatePacketBatchReadWaiter()
					if !ok {
						t.Fatal("batch reader unavailable")
					}

					options.BatchSize = 32
					reader.InitializeReadWaiter(options)

					buffers, destinations, err :=
						reader.WaitReadPackets()

					if err != nil {
						t.Fatal(err)
					}

					if len(buffers) != 1 ||
						len(destinations) != 1 {
						t.Fatal("invalid batch")
					}

					result = buffers[0]
					destination = destinations[0]
				} else {
					conn.InitializeReadWaiter(options)

					var err error
					result, destination, err =
						conn.WaitReadPacket()

					if err != nil {
						t.Fatal(err)
					}
				}

				defer result.Release()

				if (result == original) != reuse {
					t.Fatal("unexpected buffer allocation")
				}

				if !bytes.Equal(result.Bytes(), payload) {
					t.Fatal("payload corrupted")
				}

				if destination != expected {
					t.Fatal("destination mismatch")
				}

				if result.Start() < options.FrontHeadroom ||
					result.FreeLen() < options.RearHeadroom {
					t.Fatal("insufficient headroom")
				}
			})
		}
	}
}
