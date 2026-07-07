package steam

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"hash/crc32"
	"io"
	"log"
	"net"
	"sync"
	"time"
)

var steamRsaPublicKey = func() *rsa.PublicKey {
	pemBlock, _ := pem.Decode([]byte("-----BEGIN PUBLIC KEY-----\n" +
		"MIGdMA0GCSqGSIb3DQEBAQUAA4GLADCBhwKBgQDf7BrWLBBmLBc1OhSwfFkRf53T\n" +
		"2Ct64+AVzRkeRuh7h3SiGEYxqQMUeYKO6UWiSRKpI2hzic9pobFhRr3Bvr/WARvY\n" +
		"gdTckPv+T1JzZsuVcNfFjrocejN1oWI0Rrtgt4Bo+hOneoo3S57G9F1fOpn5nsQ6\n" +
		"6WOiu4gZKODnFMBCiQIBEQ==\n" +
		"-----END PUBLIC KEY-----"))
	if pemBlock == nil {
		panic("failed to decode PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(pemBlock.Bytes)
	if err != nil {
		panic("parse rsa key: " + err.Error())
	}
	return pub.(*rsa.PublicKey)
}()

type TCPTransport struct {
	conn          net.Conn
	mu            sync.Mutex
	sessionKey    []byte
	pendingJobs   map[string]*PendingJob
	msgHandler    func(msgType int32, body, hdr []byte)
	disconnectHandler func()
}

func newTCPTransport() *TCPTransport {
	return &TCPTransport{
		pendingJobs: make(map[string]*PendingJob),
	}
}

func (t *TCPTransport) connect(host string, port int) error {
	addr := fmt.Sprintf("%s:%d", host, port)
	log.Printf("connecting TCP to %s", addr)

	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return fmt.Errorf("tcp dial %s: %w", addr, err)
	}
	t.conn = conn

	if err := t.doEncryptHandshake(); err != nil {
		conn.Close()
		return fmt.Errorf("encrypt handshake: %w", err)
	}

	go t.readLoop()
	return nil
}

func (t *TCPTransport) doEncryptHandshake() error {
	// 1. Receive ChannelEncryptRequest (non-protobuf)
	hdr := make([]byte, 8)
	if _, err := io.ReadFull(t.conn, hdr); err != nil {
		return fmt.Errorf("read encrypt req hdr: %w", err)
	}
	payloadLen := binary.LittleEndian.Uint32(hdr[:4])
	if string(hdr[4:8]) != "VT01" {
		return fmt.Errorf("bad magic: %s", string(hdr[4:8]))
	}
	payload := make([]byte, payloadLen)
	if _, err := io.ReadFull(t.conn, payload); err != nil {
		return fmt.Errorf("read encrypt req payload: %w", err)
	}

	// Parse non-protobuf header (20 bytes for encrypt messages)
	emsg := binary.LittleEndian.Uint32(payload[:4])
	if emsg != 1303 {
		return fmt.Errorf("expected encrypt request 1303, got %d", emsg)
	}
	// Skip targetJobID (8) + sourceJobID (8) = 16 bytes
	body := payload[20:]

	// Body: protocol(4) + universe(4) + nonce(16)
	proto := binary.LittleEndian.Uint32(body[:4])
	body = body[8:] // skip protocol + universe
	nonce := body[:16]

	sessionKey := make([]byte, 32)
	if _, err := rand.Read(sessionKey); err != nil {
		return fmt.Errorf("generate session key: %w", err)
	}
	t.sessionKey = sessionKey

	plaintext := append([]byte{}, sessionKey...)
	plaintext = append(plaintext, nonce...)

	ciphertext, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, steamRsaPublicKey, plaintext, nil)
	if err != nil {
		return fmt.Errorf("rsa encrypt: %w", err)
	}

	crc := crc32.ChecksumIEEE(ciphertext)

	// Build response body: protocol(4) + keySize(4) + key(cipherLen) + crc(4) + zero(4)
	respBody := make([]byte, 0, 4+4+len(ciphertext)+4+4)
	respBody = binary.LittleEndian.AppendUint32(respBody, proto)
	respBody = binary.LittleEndian.AppendUint32(respBody, uint32(len(ciphertext)))
	respBody = append(respBody, ciphertext...)
	respBody = binary.LittleEndian.AppendUint32(respBody, crc)
	respBody = binary.LittleEndian.AppendUint32(respBody, 0)

	// Non-protobuf header for encrypt response: emsg(4) + targetJobID(8) + sourceJobID(8)
	respHdr := make([]byte, 0, 4+8+8)
	respHdr = binary.LittleEndian.AppendUint32(respHdr, 1304)
	respHdr = binary.LittleEndian.AppendUint64(respHdr, ^uint64(0))
	respHdr = binary.LittleEndian.AppendUint64(respHdr, ^uint64(0))

	fullPayload := append(respHdr, respBody...)
	frame := t.buildFrame(fullPayload)
	if _, err := t.conn.Write(frame); err != nil {
		return fmt.Errorf("send encrypt response: %w", err)
	}

	// 3. Receive ChannelEncryptResult
	if _, err := io.ReadFull(t.conn, hdr); err != nil {
		return fmt.Errorf("read result hdr: %w", err)
	}
	payloadLen = binary.LittleEndian.Uint32(hdr[:4])
	payload = make([]byte, payloadLen)
	if _, err := io.ReadFull(t.conn, payload); err != nil {
		return fmt.Errorf("read result payload: %w", err)
	}

	emsg = binary.LittleEndian.Uint32(payload[:4])
	if emsg != 1305 {
		return fmt.Errorf("expected encrypt result 1305, got %d", emsg)
	}
	result := binary.LittleEndian.Uint32(payload[20:24])
	if result != 1 {
		return fmt.Errorf("encrypt result: %d", result)
	}

	log.Printf("encrypted channel established")
	return nil
}

func (t *TCPTransport) buildFrame(payload []byte) []byte {
	frame := make([]byte, 8+len(payload))
	binary.LittleEndian.PutUint32(frame[:4], uint32(len(payload)))
	copy(frame[4:8], "VT01")
	copy(frame[8:], payload)
	return frame
}

func (t *TCPTransport) sendProtobuf(msgType int32, header, body []byte) error {
	headLen := len(header)
	payload := make([]byte, 0, 8+headLen+len(body))
	payload = binary.LittleEndian.AppendUint32(payload, uint32(msgType)|PROTO_MASK)
	payload = binary.LittleEndian.AppendUint32(payload, uint32(headLen))
	payload = append(payload, header...)
	payload = append(payload, body...)

	plaintext := t.symmetricEncrypt(payload)
	frame := t.buildFrame(plaintext)

	t.mu.Lock()
	defer t.mu.Unlock()
	_, err := t.conn.Write(frame)
	return err
}

func (t *TCPTransport) sendMessageWithJob(msgType int32, header []byte, body []byte) ([]byte, error) {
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

	if err := t.sendProtobuf(msgType, h.buf, body); err != nil {
		t.removeJob(jobID)
		return nil, err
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

func (t *TCPTransport) sendServiceCall(apiInterface, apiMethod string, apiVersion int, body []byte) ([]byte, error) {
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

	if err := t.sendProtobuf(k_EMsgServiceMethodCallFromClientNonAuthed, h.buf, body); err != nil {
		t.removeJob(jobID)
		return nil, err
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

func (t *TCPTransport) addJob(id string, pj *PendingJob) {
	t.mu.Lock()
	t.pendingJobs[id] = pj
	t.mu.Unlock()
}

func (t *TCPTransport) removeJob(id string) {
	t.mu.Lock()
	delete(t.pendingJobs, id)
	t.mu.Unlock()
}

func (t *TCPTransport) readLoop() {
	for {
		t.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		hdr := make([]byte, 8)
		if _, err := io.ReadFull(t.conn, hdr); err != nil {
			if h := t.disconnectHandler; h != nil {
				h()
			}
			return
		}
		payloadLen := binary.LittleEndian.Uint32(hdr[:4])
		if string(hdr[4:8]) != "VT01" {
			log.Printf("bad tcp magic")
			return
		}
		payload := make([]byte, payloadLen)
		if _, err := io.ReadFull(t.conn, payload); err != nil {
			return
		}

		plaintext, err := t.symmetricDecrypt(payload)
		if err != nil {
			plaintext = payload
		}

		if len(plaintext) < 8 {
			continue
		}
		rawType := binary.LittleEndian.Uint32(plaintext[:4])
		hdrLen := int(binary.LittleEndian.Uint32(plaintext[4:8]))
		if rawType&PROTO_MASK == 0 {
			// Non-protobuf message (e.g., legacy LogOnResponse)
			if h := t.msgHandler; h != nil {
				h(int32(rawType), plaintext[4:], nil)
			}
			continue
		}
		body := plaintext[8+hdrLen:]
		msgType := rawType & 0x7FFFFFFF

		if msgType == k_EMsgMulti {
			t.handleMulti(body)
			continue
		}

		t.handleMessage(int32(msgType), body, plaintext[8:8+hdrLen])
	}
}

func (t *TCPTransport) handleMulti(data []byte) {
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
		gr, _ := gzip.NewReader(bytes.NewReader(body))
		if gr != nil {
			body, _ = io.ReadAll(gr)
			gr.Close()
		}
	}
	for len(body) >= 4 {
		chunkSize := int(binary.LittleEndian.Uint32(body[:4]))
		body = body[4:]
		if chunkSize > len(body) {
			break
		}
		// Recursively process sub-messages
		sub := body[:chunkSize]
		if len(sub) >= 8 {
			rawType := binary.LittleEndian.Uint32(sub[:4])
			hdrLen := int(binary.LittleEndian.Uint32(sub[4:8]))
			if rawType&PROTO_MASK != 0 {
				sBody := sub[8+hdrLen:]
				msgType := rawType & 0x7FFFFFFF
				t.handleMessage(int32(msgType), sBody, sub[8:8+hdrLen])
			}
		}
		body = body[chunkSize:]
	}
}

func (t *TCPTransport) handleMessage(msgType int32, body, hdr []byte) {
	r := &protoReader{data: hdr}
	var jobidTarget string
	var eresult int32

	for r.remaining() > 0 {
		field, wt, ok := r.readField()
		if !ok {
			break
		}
		switch field {
		case 11:
			if wt == 1 {
				jobidTarget = fmt.Sprintf("%d", int64(binary.LittleEndian.Uint64(r.data[r.off:r.off+8])))
				r.off += 8
			} else {
				r.skipField(wt)
			}
		case 13:
			eresult = r.int32_()
		default:
			r.skipField(wt)
		}
	}

	if jobidTarget != "" {
		t.mu.Lock()
		pj, ok := t.pendingJobs[jobidTarget]
		if ok {
			if pj.expectedMsgType != 0 && pj.expectedMsgType != msgType {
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

	if h := t.msgHandler; h != nil {
		h(msgType, body, hdr)
	}
}

func (t *TCPTransport) symmetricEncrypt(input []byte) []byte {
	if t.sessionKey == nil {
		return input
	}
	random := make([]byte, 3)
	rand.Read(random)

	hmacKey := t.sessionKey[:16]
	mac := hmac.New(sha1.New, hmacKey)
	mac.Write(random)
	mac.Write(input)
	hash := mac.Sum(nil)

	iv := make([]byte, 16)
	copy(iv[:13], hash[:13])
	copy(iv[13:], random)

	block, _ := aes.NewCipher(t.sessionKey)
	encryptedIV := make([]byte, 16)
	block.Encrypt(encryptedIV, iv)

	padded := pkcs7Pad(input, 16)
	cbc := cipher.NewCBCEncrypter(block, iv)
	ciphertext := make([]byte, len(padded))
	cbc.CryptBlocks(ciphertext, padded)

	result := make([]byte, 0, 16+len(ciphertext))
	result = append(result, encryptedIV...)
	result = append(result, ciphertext...)
	return result
}

func (t *TCPTransport) symmetricDecrypt(input []byte) ([]byte, error) {
	if t.sessionKey == nil {
		return input, nil
	}
	if len(input) < 16 {
		return nil, fmt.Errorf("too short")
	}

	block, _ := aes.NewCipher(t.sessionKey)
	encryptedIV := input[:16]
	ciphertext := input[16:]

	iv := make([]byte, 16)
	block.Decrypt(iv, encryptedIV)

	cbc := cipher.NewCBCDecrypter(block, iv)
	plaintext := make([]byte, len(ciphertext))
	cbc.CryptBlocks(plaintext, ciphertext)

	plaintext, err := pkcs7Unpad(plaintext, 16)
	if err != nil {
		return nil, err
	}

	hmacKey := t.sessionKey[:16]
	random := iv[13:]
	mac := hmac.New(sha1.New, hmacKey)
	mac.Write(random)
	mac.Write(plaintext)
	hash := mac.Sum(nil)

	if string(hash[:13]) != string(iv[:13]) {
		return nil, fmt.Errorf("hmac mismatch")
	}
	return plaintext, nil
}

func (t *TCPTransport) SetMessageHandler(handler func(msgType int32, body, hdr []byte)) {
	t.msgHandler = handler
}

func (t *TCPTransport) SetDisconnectHandler(handler func()) {
	t.disconnectHandler = handler
}

func (t *TCPTransport) close() {
	if t.conn != nil {
		t.conn.Close()
	}
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	padding := blockSize - len(data)%blockSize
	padded := make([]byte, len(data)+padding)
	copy(padded, data)
	for i := len(data); i < len(padded); i++ {
		padded[i] = byte(padding)
	}
	return padded
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, fmt.Errorf("invalid padding")
	}
	p := int(data[len(data)-1])
	if p == 0 || p > blockSize {
		return nil, fmt.Errorf("invalid padding value")
	}
	for i := len(data) - p; i < len(data); i++ {
		if data[i] != byte(p) {
			return nil, fmt.Errorf("invalid padding byte")
		}
	}
	return data[:len(data)-p], nil
}
