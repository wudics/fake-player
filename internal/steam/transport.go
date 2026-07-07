package steam

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

func expectedResponseType(reqType int32) int32 {
	switch reqType {
	case k_EMsgClientGetAppOwnershipTicket:
		return k_EMsgClientGetAppOwnershipTicketResponse
	}
	return 0
}

type ServiceResponse struct {
	Body  []byte
	EResult int32
}

type PendingJob struct {
	result           chan ServiceResponse
	timer            *time.Timer
	expectedMsgType  int32
}

type WSTransport struct {
	conn              *websocket.Conn
	mu                sync.Mutex
	pendingJobs       map[string]*PendingJob
	clientSession     int32
	msgHandler        func(msgType int32, body, hdr []byte)
	disconnectHandler func()
}

func newWSTransport() *WSTransport {
	return &WSTransport{
		pendingJobs: make(map[string]*PendingJob),
	}
}

func (t *WSTransport) connect(cmAddr string) error {
	u := url.URL{Scheme: "wss", Host: cmAddr, Path: "/cmsocket/"}
	log.Printf("connecting WebSocket to %s", u.String())

	dialer := &websocket.Dialer{
		HandshakeTimeout: 10 * time.Second,
	}

	if p := proxyFromEnv(); p != nil {
		dialer.NetDial = func(network, addr string) (net.Conn, error) {
			// try proxy first
			conn, err := proxyConnect(p.Host, addr)
			if err == nil {
				return conn, nil
			}
			log.Printf("proxy connect to %s failed: %v, trying direct...", addr, err)
			return net.DialTimeout(network, addr, 10*time.Second)
		}
	}

	conn, _, err := dialer.Dial(u.String(), nil)
	if err != nil {
		return fmt.Errorf("ws dial %s: %w", u.String(), err)
	}
	t.conn = conn

	go t.readLoop()

	h := &protoWriter{}
	h.fixed64(1, 0)
	hello := &protoWriter{}
	hello.uint32(1, 65580)
	t.sendProtobuf(k_EMsgClientHello, h.buf, hello.buf)

	return nil
}

func (t *WSTransport) sendProtobuf(msgType int32, header, body []byte) error {
	hdrLen := len(header)
	totalLen := 8 + hdrLen + len(body)
	buf := make([]byte, totalLen)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(msgType)|PROTO_MASK)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(hdrLen))
	copy(buf[8:], header)
	copy(buf[8+hdrLen:], body)
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.conn.WriteMessage(websocket.BinaryMessage, buf)
}

func (t *WSTransport) SetMessageHandler(handler func(msgType int32, body, hdr []byte)) {
	t.msgHandler = handler
}

func (t *WSTransport) SetDisconnectHandler(handler func()) {
	t.disconnectHandler = handler
}

func (t *WSTransport) sendMessageWithJob(msgType int32, header []byte, body []byte) ([]byte, error) {
	jobBuf := make([]byte, 8)
	rand.Read(jobBuf)
	jobBuf[0] &= 0x7f
	jobIDInt := int64(binary.BigEndian.Uint64(jobBuf))
	jobID := fmt.Sprintf("%d", jobIDInt)

	pj := &PendingJob{result: make(chan ServiceResponse, 1), timer: time.AfterFunc(10*time.Second, func() {
		t.removeJob(jobID)
	}), expectedMsgType: expectedResponseType(msgType)}
	t.addJob(jobID, pj)

	h := &protoWriter{}
	h.fixed64(1, 0)
	h.fixed64(10, uint64(jobIDInt))
	if len(header) > 0 {
		h.buf = append(h.buf, header...)
	}

	hdr := make([]byte, 8)
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(msgType)|PROTO_MASK)
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(h.buf)))

	frame := append(hdr, h.buf...)
	frame = append(frame, body...)

	t.mu.Lock()
	err := t.conn.WriteMessage(websocket.BinaryMessage, frame)
	t.mu.Unlock()
	if err != nil {
		t.removeJob(jobID)
		return nil, fmt.Errorf("send msg %d: %w", msgType, err)
	}

	select {
	case sr := <-pj.result:
		if sr.EResult != 0 && sr.EResult != 1 {
			return nil, fmt.Errorf("msg %d failed: eresult=%d", msgType, sr.EResult)
		}
		return sr.Body, nil
	case <-time.After(15 * time.Second):
		t.removeJob(jobID)
		return nil, fmt.Errorf("msg %d timed out", msgType)
	}
}

func (t *WSTransport) sendServiceCall(apiInterface, apiMethod string, apiVersion int, body []byte) ([]byte, error) {
	targetName := fmt.Sprintf("%s.%s#%d", apiInterface, apiMethod, apiVersion)

	jobBuf := make([]byte, 8)
	rand.Read(jobBuf)
	jobBuf[0] &= 0x7f
	jobIDInt := int64(binary.BigEndian.Uint64(jobBuf))
	jobID := fmt.Sprintf("%d", jobIDInt)

	pj := &PendingJob{result: make(chan ServiceResponse, 1), timer: time.AfterFunc(10*time.Second, func() {
		t.removeJob(jobID)
	}), expectedMsgType: 0}
	t.addJob(jobID, pj)

	h := &protoWriter{}
	h.fixed64(1, 0)
	h.fixed64(10, uint64(jobIDInt))
	h.string_(12, targetName)
	h.uint32(32, 1)

	hdr := make([]byte, 8)
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(k_EMsgServiceMethodCallFromClientNonAuthed)|PROTO_MASK)
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(h.buf)))

	frame := append(hdr, h.buf...)
	frame = append(frame, body...)

	t.mu.Lock()
	err := t.conn.WriteMessage(websocket.BinaryMessage, frame)
	t.mu.Unlock()
	if err != nil {
		t.removeJob(jobID)
		return nil, fmt.Errorf("send service call: %w", err)
	}

	select {
	case sr := <-pj.result:
		if sr.EResult != 0 && sr.EResult != 1 {
			return nil, fmt.Errorf("service call failed: eresult=%d", sr.EResult)
		}
		return sr.Body, nil
	case <-time.After(15 * time.Second):
		t.removeJob(jobID)
		return nil, fmt.Errorf("service call %s timed out", targetName)
	}
}

func (t *WSTransport) addJob(id string, pj *PendingJob) {
	t.mu.Lock()
	t.pendingJobs[id] = pj
	t.mu.Unlock()
}

func (t *WSTransport) removeJob(id string) {
	t.mu.Lock()
	delete(t.pendingJobs, id)
	t.mu.Unlock()
}

func (t *WSTransport) readLoop() {
	for {
		_, msg, err := t.conn.ReadMessage()
		if err != nil {
			log.Printf("ws read error: %v", err)
			t.conn = nil
			if h := t.disconnectHandler; h != nil {
				h()
			}
			return
		}
		t.handleMessage(msg)
	}
}

func (t *WSTransport) handleMessage(msg []byte) {
	if len(msg) < 8 {
		return
	}

	rawType := binary.LittleEndian.Uint32(msg[0:4])
	hdrLen := int(binary.LittleEndian.Uint32(msg[4:8]))

	if rawType&PROTO_MASK == 0 {
		return
	}

	payload := msg[8:]
	body := payload[hdrLen:]
	msgType := rawType & 0x7FFFFFFF

	if msgType == k_EMsgMulti {
		t.handleMulti(body)
		return
	}

	t.handleSingleMessage(int32(msgType), body, payload[:hdrLen])
}

func (t *WSTransport) handleMulti(data []byte) {
	r := &protoReader{data: data}
	var body []byte
	var sizeUnzipped uint32

	for r.remaining() > 0 {
		field, wt, ok := r.readField()
		if !ok {
			break
		}
		switch field {
		case 1:
			sizeUnzipped = r.uint32_()
		case 2:
			body = []byte(r.string_())
		default:
			r.skipField(wt)
		}
	}

	if len(body) == 0 {
		return
	}

	if sizeUnzipped > 0 {
		gr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			log.Printf("gzip error: %v", err)
			return
		}
		body, err = io.ReadAll(gr)
		gr.Close()
		if err != nil {
			log.Printf("gunzip error: %v", err)
			return
		}
	}

	for len(body) >= 4 {
		chunkSize := int(binary.LittleEndian.Uint32(body[:4]))
		body = body[4:]
		if chunkSize > len(body) {
			break
		}
		t.handleMessage(body[:chunkSize])
		body = body[chunkSize:]
	}
}

func (t *WSTransport) handleSingleMessage(msgType int32, body []byte, hdr []byte) {
	protoHdr := &protoReader{data: hdr}
	var jobidTarget string
	var eresult int32

	for protoHdr.remaining() > 0 {
		field, wt, ok := protoHdr.readField()
		if !ok {
			break
		}
		switch field {
		case 11:
			if wt == 1 {
				jobidTarget = fmt.Sprintf("%d", int64(binary.LittleEndian.Uint64(protoHdr.data[protoHdr.off:protoHdr.off+8])))
				protoHdr.off += 8
			} else {
				protoHdr.skipField(wt)
			}
		case 13:
			eresult = protoHdr.int32_()
		default:
			protoHdr.skipField(wt)
		}
	}

	if eresult != 0 && eresult != 1 {
		log.Printf("job %s: eresult=%d", jobidTarget, eresult)
	}

	if jobidTarget != "" {
		t.mu.Lock()
		pj, ok := t.pendingJobs[jobidTarget]
		if ok {
			if pj.expectedMsgType != 0 && pj.expectedMsgType != msgType {
				// Wrong message type matched, let it fall through to handler
				ok = false
			} else {
				delete(t.pendingJobs, jobidTarget)
				pj.timer.Stop()
			}
		}
		t.mu.Unlock()
		if ok {
			pj.result <- ServiceResponse{Body: body, EResult: eresult}
			return
		}
	}

	// no job matched, forward to handler
	t.mu.Lock()
	h := t.msgHandler
	t.mu.Unlock()
	if h != nil {
		h(msgType, body, hdr)
	}
}

func (t *WSTransport) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.conn != nil {
		t.conn.Close()
	}
}

func proxyFromEnv() *url.URL {
	envs := []string{
		"HTTPS_PROXY", "https_proxy",
		"HTTP_PROXY", "http_proxy",
		"ALL_PROXY", "all_proxy",
	}
	for _, e := range envs {
		if v := os.Getenv(e); v != "" {
			if u, err := url.Parse(v); err == nil {
				return u
			}
		}
	}
	return nil
}

func proxyConnect(proxyHost, targetAddr string) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", proxyHost, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("connect to proxy %s: %w", proxyHost, err)
	}
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	defer conn.SetDeadline(time.Time{})

	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: Keep-Alive\r\n\r\n", targetAddr, targetAddr)
	if _, err := conn.Write([]byte(req)); err != nil {
		conn.Close()
		return nil, fmt.Errorf("send CONNECT: %w", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("read CONNECT response: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		conn.Close()
		return nil, fmt.Errorf("CONNECT %s returned %d", targetAddr, resp.StatusCode)
	}
	return conn, nil
}
