package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/pion/logging"
	"github.com/pion/sctp"
)

const (
	ppidDCEP        = sctp.PayloadProtocolIdentifier(50)
	ppidString      = sctp.PayloadProtocolIdentifier(51)
	ppidBinary      = sctp.PayloadProtocolIdentifier(53)
	ppidEmptyString = sctp.PayloadProtocolIdentifier(56)
	ppidEmptyBinary = sctp.PayloadProtocolIdentifier(57)
)

type peerEvent struct {
	Kind             string `json:"kind"`
	StreamID         uint16 `json:"stream_id"`
	ChannelType      byte   `json:"channel_type"`
	Priority         uint16 `json:"priority"`
	ReliabilityParam uint32 `json:"reliability_param"`
	LabelHex         string `json:"label_hex"`
	ProtocolHex      string `json:"protocol_hex"`
	PayloadHex       string `json:"payload_hex"`
	Reason           string `json:"reason"`
}

type peerResp struct {
	OK       bool        `json:"ok"`
	Error    string      `json:"error"`
	State    string      `json:"state"`
	PeerID   int         `json:"peer_id"`
	StreamID uint16      `json:"stream_id"`
	Pkts     []string    `json:"pkts"`
	Events   []peerEvent `json:"events"`
}

type dummyAddr string

func (d dummyAddr) Network() string { return "sctp-pipe" }
func (d dummyAddr) String() string  { return string(d) }

// bridgeConn implements net.Conn directly bridging pion/sctp datagrams to the
// pure MoonBit moonsctp JS ESM state machine via stdin/stdout JSON lines.
type bridgeConn struct {
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	scanner  *bufio.Scanner
	mu       sync.Mutex
	start    time.Time
	inCh     chan []byte
	evMu     sync.Mutex
	events   []peerEvent
	evNotify chan struct{}
	closeCh  chan struct{}
	closed   sync.Once
}

func newBridgeConn(peerScript string) (*bridgeConn, error) {
	cmd := exec.Command("node", peerScript)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	bc := &bridgeConn{
		cmd:      cmd,
		stdin:    stdin,
		scanner:  sc,
		start:    time.Now(),
		inCh:     make(chan []byte, 512),
		evNotify: make(chan struct{}, 1),
		closeCh:  make(chan struct{}),
	}
	go bc.tickLoop()
	return bc, nil
}

func (b *bridgeConn) nowMs() int {
	return int(time.Since(b.start).Milliseconds())
}

func (b *bridgeConn) call(req map[string]any) (peerResp, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	line, err := json.Marshal(req)
	if err != nil {
		return peerResp{}, err
	}
	if _, err := b.stdin.Write(append(line, '\n')); err != nil {
		return peerResp{}, err
	}
	if !b.scanner.Scan() {
		if err := b.scanner.Err(); err != nil {
			return peerResp{}, err
		}
		return peerResp{}, io.EOF
	}
	var resp peerResp
	if err := json.Unmarshal(b.scanner.Bytes(), &resp); err != nil {
		return peerResp{}, fmt.Errorf("unmarshal bridge resp: %w (%s)", err, b.scanner.Text())
	}
	if !resp.OK {
		return resp, fmt.Errorf("moonsctp bridge error: %s", resp.Error)
	}
	if len(resp.Events) > 0 {
		b.evMu.Lock()
		b.events = append(b.events, resp.Events...)
		b.evMu.Unlock()
		select {
		case b.evNotify <- struct{}{}:
		default:
		}
	}
	for _, hexPkt := range resp.Pkts {
		raw, err := hex.DecodeString(hexPkt)
		if err != nil {
			return resp, err
		}
		select {
		case b.inCh <- raw:
		case <-b.closeCh:
			return resp, io.ErrClosedPipe
		}
	}
	return resp, nil
}

func (b *bridgeConn) tickLoop() {
	ticker := time.NewTicker(40 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-b.closeCh:
			return
		case <-ticker.C:
			_, _ = b.call(map[string]any{"cmd": "tick", "now_ms": b.nowMs()})
		}
	}
}

func (b *bridgeConn) waitEvent(pred func(peerEvent) bool, timeout time.Duration) (peerEvent, error) {
	deadline := time.After(timeout)
	for {
		b.evMu.Lock()
		for i, ev := range b.events {
			if pred(ev) {
				b.events = append(b.events[:i], b.events[i+1:]...)
				b.evMu.Unlock()
				return ev, nil
			}
		}
		b.evMu.Unlock()
		select {
		case <-b.evNotify:
		case <-deadline:
			return peerEvent{}, fmt.Errorf("timed out waiting for moonsctp event")
		}
	}
}

func (b *bridgeConn) Read(p []byte) (int, error) {
	select {
	case <-b.closeCh:
		return 0, io.EOF
	case pkt := <-b.inCh:
		n := copy(p, pkt)
		return n, nil
	}
}

func (b *bridgeConn) Write(p []byte) (int, error) {
	select {
	case <-b.closeCh:
		return 0, io.ErrClosedPipe
	default:
	}
	_, err := b.call(map[string]any{
		"cmd":    "rx",
		"hex":    hex.EncodeToString(p),
		"now_ms": b.nowMs(),
	})
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (b *bridgeConn) Close() error {
	b.closed.Do(func() {
		close(b.closeCh)
		_ = b.stdin.Close()
		_ = b.cmd.Process.Kill()
		_ = b.cmd.Wait()
	})
	return nil
}

func (b *bridgeConn) LocalAddr() net.Addr                { return dummyAddr("pion:5000") }
func (b *bridgeConn) RemoteAddr() net.Addr               { return dummyAddr("moonsctp:5000") }
func (b *bridgeConn) SetDeadline(t time.Time) error      { return nil }
func (b *bridgeConn) SetReadDeadline(t time.Time) error  { return nil }
func (b *bridgeConn) SetWriteDeadline(t time.Time) error { return nil }

func encodeDCEPOpen(channelType byte, priority uint16, relParam uint32, label, protocol string) []byte {
	buf := make([]byte, 12+len(label)+len(protocol))
	buf[0] = 0x03 // DATA_CHANNEL_OPEN
	buf[1] = channelType
	binary.BigEndian.PutUint16(buf[2:4], priority)
	binary.BigEndian.PutUint32(buf[4:8], relParam)
	binary.BigEndian.PutUint16(buf[8:10], uint16(len(label)))
	binary.BigEndian.PutUint16(buf[10:12], uint16(len(protocol)))
	copy(buf[12:], label)
	copy(buf[12+len(label):], protocol)
	return buf
}

func must(err error, ctx string) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "[FAIL] %s: %v\n", ctx, err)
		os.Exit(1)
	}
}

func runPionClientToMoonServer(peerScript string) {
	fmt.Println("[1/2] Live Interop: pion/sctp Client <-> moonsctp Server (4-Way Cookie + Multi-Stream + RFC 8832 DCEP)")
	conn, err := newBridgeConn(peerScript)
	must(err, "start moonsctp server bridge")
	defer conn.Close()

	_, err = conn.call(map[string]any{"cmd": "init", "role": "server"})
	must(err, "init moonsctp server")

	lf := logging.NewDefaultLoggerFactory()
	assoc, err := sctp.Client(sctp.Config{
		NetConn:       conn,
		LoggerFactory: lf,
	})
	must(err, "pion/sctp Client 4-way handshake with moonsctp Server")
	defer assoc.Close()

	_, err = conn.waitEvent(func(e peerEvent) bool { return e.Kind == "connected" }, 5*time.Second)
	must(err, "moonsctp Server Connected event")
	fmt.Println("  [PASS] 4-Way Stateless HMAC Cookie Handshake Established (pion/sctp Client <-> moonsctp Server)")

	// Open Stream 0 (Reliable Ordered "pion-chat") via RFC 8832 DATA_CHANNEL_OPEN
	s0, err := assoc.OpenStream(0, ppidDCEP)
	must(err, "pion OpenStream(0)")
	open0 := encodeDCEPOpen(0x00, 256, 0, "pion-chat", "json")
	_, err = s0.WriteSCTP(open0, ppidDCEP)
	must(err, "pion WriteSCTP DATA_CHANNEL_OPEN stream 0")

	ev0, err := conn.waitEvent(func(e peerEvent) bool { return e.Kind == "channel_opened" && e.StreamID == 0 }, 5*time.Second)
	must(err, "moonsctp Server channel_opened stream 0")
	lbl0, _ := hex.DecodeString(ev0.LabelHex)
	proto0, _ := hex.DecodeString(ev0.ProtocolHex)
	if string(lbl0) != "pion-chat" || string(proto0) != "json" {
		must(fmt.Errorf("unexpected label=%q proto=%q", lbl0, proto0), "verify stream 0 DCEP OPEN")
	}

	buf := make([]byte, 4096)
	n, ppi, err := s0.ReadSCTP(buf)
	must(err, "pion ReadSCTP DATA_CHANNEL_ACK stream 0")
	if ppi != ppidDCEP || !bytes.Equal(buf[:n], []byte{0x02}) {
		must(fmt.Errorf("expected DCEP ACK [0x02] ppid=50, got %x ppid=%d", buf[:n], ppi), "verify stream 0 DCEP ACK")
	}
	fmt.Println("  [PASS] RFC 8832 DATA_CHANNEL_OPEN -> DATA_CHANNEL_ACK verified on Stream 0 (pion -> moonsctp)")

	// Open Stream 2 (Reliable Unordered "pion-bin")
	s2, err := assoc.OpenStream(2, ppidDCEP)
	must(err, "pion OpenStream(2)")
	open2 := encodeDCEPOpen(0x80, 512, 0, "pion-bin", "")
	_, err = s2.WriteSCTP(open2, ppidDCEP)
	must(err, "pion WriteSCTP DATA_CHANNEL_OPEN stream 2")
	_, err = conn.waitEvent(func(e peerEvent) bool { return e.Kind == "channel_opened" && e.StreamID == 2 }, 5*time.Second)
	must(err, "moonsctp Server channel_opened stream 2")
	n, ppi, err = s2.ReadSCTP(buf)
	must(err, "pion ReadSCTP DATA_CHANNEL_ACK stream 2")
	if ppi != ppidDCEP || !bytes.Equal(buf[:n], []byte{0x02}) {
		must(fmt.Errorf("expected DCEP ACK on stream 2, got %x ppid=%d", buf[:n], ppi), "verify stream 2 DCEP ACK")
	}

	// Bidirectional multi-stream UTF-8 String (PPID 51), Binary (PPID 53), Empty String (PPID 56)
	_, err = s0.WriteSCTP([]byte("hello moonsctp from pion/sctp!"), ppidString)
	must(err, "pion send string stream 0")
	_, err = s2.WriteSCTP([]byte{0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02}, ppidBinary)
	must(err, "pion send binary stream 2")
	_, err = s0.WriteSCTP([]byte{0x00}, ppidEmptyString)
	must(err, "pion send empty string PPID 56 stream 0")

	evText, err := conn.waitEvent(func(e peerEvent) bool { return e.Kind == "text" && e.StreamID == 0 && e.PayloadHex != "" }, 5*time.Second)
	must(err, "moonsctp Server receive text")
	gotText, _ := hex.DecodeString(evText.PayloadHex)
	if string(gotText) != "hello moonsctp from pion/sctp!" {
		must(fmt.Errorf("text mismatch: %q", gotText), "verify text")
	}
	evBin, err := conn.waitEvent(func(e peerEvent) bool { return e.Kind == "binary" && e.StreamID == 2 }, 5*time.Second)
	must(err, "moonsctp Server receive binary")
	if evBin.PayloadHex != "deadbeef0102" {
		must(fmt.Errorf("binary mismatch: %s", evBin.PayloadHex), "verify binary")
	}
	_, err = conn.waitEvent(func(e peerEvent) bool { return e.Kind == "text" && e.StreamID == 0 && e.PayloadHex == "" }, 5*time.Second)
	must(err, "moonsctp Server receive RFC 8831 §6.6 empty string PPID 56")

	// Server -> Client replies on both streams
	_, err = conn.call(map[string]any{
		"cmd":         "send_text",
		"stream_id":   0,
		"payload_hex": hex.EncodeToString([]byte("reply from moonsctp server!")),
		"now_ms":      conn.nowMs(),
	})
	must(err, "moonsctp Server send_text")
	_, err = conn.call(map[string]any{
		"cmd":         "send_bin",
		"stream_id":   2,
		"payload_hex": "cafebabe",
		"now_ms":      conn.nowMs(),
	})
	must(err, "moonsctp Server send_bin")

	n, ppi, err = s0.ReadSCTP(buf)
	must(err, "pion ReadSCTP reply stream 0")
	if ppi != ppidString || string(buf[:n]) != "reply from moonsctp server!" {
		must(fmt.Errorf("reply0 mismatch: ppid=%d body=%q", ppi, buf[:n]), "verify reply 0")
	}
	n, ppi, err = s2.ReadSCTP(buf)
	must(err, "pion ReadSCTP reply stream 2")
	if ppi != ppidBinary || !bytes.Equal(buf[:n], []byte{0xCA, 0xFE, 0xBA, 0xBE}) {
		must(fmt.Errorf("reply2 mismatch: ppid=%d body=%x", ppi, buf[:n]), "verify reply 2")
	}
	fmt.Println("  [PASS] Multi-Stream DATA + SACK + PPID 51/53/56 Bidirectional Exchange Verified")
}

func runMoonClientToPionServer(peerScript string) {
	fmt.Println("[2/2] Live Interop: moonsctp Client <-> pion/sctp Server (4-Way Cookie + Multi-Stream + RFC 8832 DCEP)")
	conn, err := newBridgeConn(peerScript)
	must(err, "start moonsctp client bridge")
	defer conn.Close()

	// Start moonsctp client (immediately queues INIT into bridgeConn.inCh)
	_, err = conn.call(map[string]any{"cmd": "init", "role": "client"})
	must(err, "init moonsctp client")

	lf := logging.NewDefaultLoggerFactory()
	assoc, err := sctp.Server(sctp.Config{
		NetConn:       conn,
		LoggerFactory: lf,
	})
	must(err, "pion/sctp Server 4-way handshake with moonsctp Client")
	defer assoc.Close()

	_, err = conn.waitEvent(func(e peerEvent) bool { return e.Kind == "connected" }, 5*time.Second)
	must(err, "moonsctp Client Connected event")
	fmt.Println("  [PASS] 4-Way Handshake Established (moonsctp Client <-> pion/sctp Server)")

	// moonsctp Client opens Stream 0 (Reliable "moon-ctrl") and Stream 2 (PartialReliableTimedUnordered 200ms "moon-game")
	openRes0, err := conn.call(map[string]any{
		"cmd":          "open",
		"channel_type": 0x00,
		"priority":     256,
		"rel_param":    0,
		"label_hex":    hex.EncodeToString([]byte("moon-ctrl")),
		"protocol_hex": hex.EncodeToString([]byte("v1")),
		"now_ms":       conn.nowMs(),
	})
	must(err, "moonsctp open stream 0")
	if openRes0.StreamID != 0 {
		must(fmt.Errorf("expected stream 0, got %d", openRes0.StreamID), "verify even stream 0")
	}

	openRes2, err := conn.call(map[string]any{
		"cmd":          "open",
		"channel_type": 0x82,
		"priority":     512,
		"rel_param":    200,
		"label_hex":    hex.EncodeToString([]byte("moon-game")),
		"protocol_hex": "",
		"now_ms":       conn.nowMs(),
	})
	must(err, "moonsctp open stream 2")
	if openRes2.StreamID != 2 {
		must(fmt.Errorf("expected stream 2, got %d", openRes2.StreamID), "verify even stream 2")
	}

	// pion/sctp Server accepts both streams, verifies exact RFC 8832 DATA_CHANNEL_OPEN wire bytes, and replies DATA_CHANNEL_ACK
	streams := make(map[uint16]*sctp.Stream)
	buf := make([]byte, 4096)
	for i := 0; i < 2; i++ {
		st, err := assoc.AcceptStream()
		must(err, "pion AcceptStream")
		sid := st.StreamIdentifier()
		streams[sid] = st
		n, ppi, err := st.ReadSCTP(buf)
		must(err, fmt.Sprintf("pion ReadSCTP OPEN stream %d", sid))
		if ppi != ppidDCEP {
			must(fmt.Errorf("expected PPID 50, got %d", ppi), "verify DCEP PPID")
		}
		var expected []byte
		if sid == 0 {
			expected = encodeDCEPOpen(0x00, 256, 0, "moon-ctrl", "v1")
		} else if sid == 2 {
			expected = encodeDCEPOpen(0x82, 512, 200, "moon-game", "")
		} else {
			must(fmt.Errorf("unexpected stream id %d", sid), "verify stream id")
		}
		if !bytes.Equal(buf[:n], expected) {
			must(fmt.Errorf("OPEN wire mismatch on stream %d: got %x want %x", sid, buf[:n], expected), "verify RFC 8832 OPEN wire bytes")
		}
		_, err = st.WriteSCTP([]byte{0x02}, ppidDCEP)
		must(err, fmt.Sprintf("pion WriteSCTP ACK stream %d", sid))
	}

	_, err = conn.waitEvent(func(e peerEvent) bool { return e.Kind == "channel_acked" && e.StreamID == 0 }, 5*time.Second)
	must(err, "moonsctp Client channel_acked stream 0")
	_, err = conn.waitEvent(func(e peerEvent) bool { return e.Kind == "channel_acked" && e.StreamID == 2 }, 5*time.Second)
	must(err, "moonsctp Client channel_acked stream 2")
	fmt.Println("  [PASS] RFC 8832 DATA_CHANNEL_OPEN -> DATA_CHANNEL_ACK byte-exact on Streams 0 & 2 (moonsctp -> pion)")

	// moonsctp Client sends String (PPID 51) on Stream 0 and Binary (PPID 53) on Stream 2
	_, err = conn.call(map[string]any{
		"cmd":         "send_text",
		"stream_id":   0,
		"payload_hex": hex.EncodeToString([]byte("hello pion from moonsctp client!")),
		"now_ms":      conn.nowMs(),
	})
	must(err, "moonsctp Client send_text")
	_, err = conn.call(map[string]any{
		"cmd":         "send_bin",
		"stream_id":   2,
		"payload_hex": "0102030405",
		"now_ms":      conn.nowMs(),
	})
	must(err, "moonsctp Client send_bin")

	n, ppi, err := streams[0].ReadSCTP(buf)
	must(err, "pion Server ReadSCTP stream 0")
	if ppi != ppidString || string(buf[:n]) != "hello pion from moonsctp client!" {
		must(fmt.Errorf("stream 0 mismatch: ppid=%d body=%q", ppi, buf[:n]), "verify stream 0 text")
	}
	n, ppi, err = streams[2].ReadSCTP(buf)
	must(err, "pion Server ReadSCTP stream 2")
	if ppi != ppidBinary || !bytes.Equal(buf[:n], []byte{1, 2, 3, 4, 5}) {
		must(fmt.Errorf("stream 2 mismatch: ppid=%d body=%x", ppi, buf[:n]), "verify stream 2 binary")
	}
	fmt.Println("  [PASS] Multi-Stream DATA + SACK + PPID 51/53 Verified (moonsctp Client -> pion/sctp Server)")
}

func main() {
	time.AfterFunc(25*time.Second, func() {
		fmt.Fprintln(os.Stderr, "[FAIL] pion/sctp live interop timed out after 25s")
		os.Exit(2)
	})
	peerScript, err := filepath.Abs("moonsctp_peer.mjs")
	must(err, "resolve moonsctp_peer.mjs")
	fmt.Println("=== MoonSCTP <-> Go github.com/pion/sctp Live Bidirectional Wire Interop ===")
	runPionClientToMoonServer(peerScript)
	runMoonClientToPionServer(peerScript)
	fmt.Println("=== SUMMARY: 2/2 BIDIRECTIONAL LIVE INTEROP SUITES PASSED (pion/sctp <-> moonsctp) ===")
}
