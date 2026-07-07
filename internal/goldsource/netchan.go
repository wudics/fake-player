package goldsource

import (
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"strings"
	"time"
)

var mungifyTable2 = []byte{
	0x05, 0x61, 0x7A, 0xED,
	0x1B, 0xCA, 0x0D, 0x9B,
	0x4A, 0xF1, 0x64, 0xC7,
	0xB5, 0x8E, 0xDF, 0xA0,
}

func byteswap32(x uint32) uint32 {
	return ((x >> 24) & 0xFF) | ((x >> 8) & 0xFF00) | ((x << 8) & 0xFF0000) | ((x << 24) & 0xFF000000)
}

func munge2(data []byte, seq byte) []byte {
	mungelen := (len(data) & ^3) / 4
	for i := 0; i < mungelen; i++ {
		c := binary.LittleEndian.Uint32(data[i*4:])

		c ^= ^(uint32(seq)) // HL1 SDK 原版: c ^= ~seq
		c = byteswap32(c)

		bc := make([]byte, 4)
		binary.LittleEndian.PutUint32(bc, c)
		for j := 0; j < 4; j++ {
			xorVal := byte(0xa5) | byte(j<<j) | byte(j) | mungifyTable2[(i+j)&0x0f]
			bc[j] ^= xorVal
		}
		c = binary.LittleEndian.Uint32(bc)
		c ^= uint32(seq) // HL1 SDK 原版: c ^= seq
		binary.LittleEndian.PutUint32(data[i*4:], c)
	}
	return data
}

func unMunge2(data []byte, seq byte) []byte {
	mungelen := (len(data) & ^3) / 4
	for i := 0; i < mungelen; i++ {
		c := binary.LittleEndian.Uint32(data[i*4:])
		c ^= uint32(seq)

		bc := make([]byte, 4)
		binary.LittleEndian.PutUint32(bc, c)
		for j := 0; j < 4; j++ {
			xorVal := byte(0xa5) | byte(j<<j) | byte(j) | mungifyTable2[(i+j)&0x0f]
			bc[j] ^= xorVal
		}
		c = binary.LittleEndian.Uint32(bc)
		c = byteswap32(c)
		c ^= ^(uint32(seq)) // HL1 SDK 原版: c ^= ~seq
		binary.LittleEndian.PutUint32(data[i*4:], c)
	}
	return data
}

type netChan struct {
	outgoingSequence         uint32
	incomingSequence         uint32
	incomingReliableSequence uint32
	conn                     *net.UDPConn
	addr                     *net.UDPAddr
	done                     chan struct{}
	ended                    chan struct{}
}

func newNetChan(conn *net.UDPConn, addr *net.UDPAddr) *netChan {
	return &netChan{
		outgoingSequence: 1,
		conn:             conn,
		addr:             addr,
		done:             make(chan struct{}),
		ended:            make(chan struct{}),
	}
}

func (nc *netChan) sendPacket(data []byte, reliable bool) error {
	seq := nc.outgoingSequence
	if reliable {
		seq |= 0x80000000
	}
	ack := nc.incomingSequence
	if nc.incomingReliableSequence > 0 && nc.incomingSequence >= nc.incomingReliableSequence {
		ack |= 0x80000000
	}

	packet := make([]byte, 8+len(data))
	binary.LittleEndian.PutUint32(packet[0:4], seq)
	binary.LittleEndian.PutUint32(packet[4:8], ack)
	copy(packet[8:], data)

	for len(packet) < 16 {
		packet = append(packet, 0x01)
	}

	nc.outgoingSequence++
	key := byte((nc.outgoingSequence - 1) & 0xFF)

	payload := packet[8:]
	payload = munge2(payload, key)
	copy(packet[8:], payload)

	_, err := nc.conn.Write(packet)
	return err
}

func (nc *netChan) processPacket(raw []byte) (payload []byte, seqNo uint32, err error) {
	if len(raw) < 8 {
		return nil, 0, fmt.Errorf("packet too short: %d", len(raw))
	}

	seqNo = binary.LittleEndian.Uint32(raw[:4])

	receivedSeq := seqNo & 0x3FFFFFFF
	nc.incomingSequence = receivedSeq
	if seqNo&0x80000000 != 0 {
		nc.incomingReliableSequence = receivedSeq
	}

	payload = make([]byte, len(raw)-8)
	copy(payload, raw[8:])

	key := byte(seqNo & 0xFF)
	payload = unMunge2(payload, key)

	if seqNo&0x40000000 != 0 {
		offset := 0
		for i := 0; i < 2; i++ {
			if offset >= len(payload) {
				break
			}
			hasFrag := payload[offset]
			offset++
			if hasFrag != 0 {
				offset += 4 + 2 + 2
			}
		}
		payload = payload[offset:]
	}

	return payload, seqNo, nil
}

func encodeStringCmd(cmd string) []byte {
	b := []byte{0x03}
	b = append(b, []byte(cmd)...)
	b = append(b, 0x00)
	for len(b) < 8 {
		b = append(b, 0x01)
	}
	return b
}

func nopPacket() []byte {
	return []byte{0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01}
}

func emptyResourceList() []byte {
	b := []byte{0x05, 0x00, 0x00} // clc_resourcelist with count=0
	for len(b) < 8 {
		b = append(b, 0x01)
	}
	return b
}

func buildClcMove(seqAck uint32, viewangles [3]float32) []byte {
	buf := make([]byte, 0, 64)
	buf = append(buf, 0x02) // clc_move

	// incoming sequence acknowledged
	ack := make([]byte, 4)
	binary.LittleEndian.PutUint32(ack, seqAck)
	buf = append(buf, ack...)

	// payloadStart - not needed for minimal packet, but included
	// This is the "start" of the actual movement data
	// In HL1, clc_move format after cmd header:
	//   4 bytes: incoming_sequenceAcknowledged (already sent above as ack)
	//   ... but actually the format is simpler for a minimal move
	// Let me check: the first byte 0x02 is clc_move
	// Then the structure is complex, but for minimal idle, we can send just
	// the command header with zeroed movement.

	// Actually from pcap analysis, minimal clc_move is about 14-32 bytes
	// Let's send a minimal empty move: just the cmd + ack fields
	// But we need to look at what the server expects more carefully

	// For now, send a 16-byte minimal clc_move that matches what
	// the server can parse without error
	for len(buf) < 16 {
		buf = append(buf, 0x00)
	}
	return buf
}

func (nc *netChan) Run() {
	defer close(nc.ended)
	log.Printf("starting netchan keep-alive...")

	if err := nc.sendPacket(encodeStringCmd("new"), true); err != nil {
		log.Printf("netchan send new failed: %v", err)
		return
	}
	log.Printf(">>> sent clc_stringcmd \"new\"")

	ticker := time.NewTicker(30 * time.Millisecond)
	defer ticker.Stop()

	lastNop := time.Now()
	lastRecv := time.Now()
	signonState := 0
	connected := false
	readBuf := make([]byte, 65536)
	sentNew := true
	sentSendres := false
	sentVModEnable := false
	sentSendents := false
	sentSpawn := false

	// Send "sendres" immediately — server sends svc_signonnum only
	// AFTER resources are sent (SV_SendRes_f → SV_SendResources)
	time.Sleep(50 * time.Millisecond)
	if err := nc.sendPacket(encodeStringCmd("sendres"), true); err != nil {
		log.Printf("netchan send sendres failed: %v", err)
		return
	}
	log.Printf(">>> sent clc_stringcmd \"sendres\"")
	sentSendres = true

	for {
		select {
		case <-nc.done:
			return
		case <-ticker.C:
			// Read incoming packets - drain all available packets
			for {
				nc.conn.SetReadDeadline(time.Now().Add(5 * time.Millisecond))
				n, err := nc.conn.Read(readBuf)
				if err != nil {
					if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
						break
					}
					log.Printf("netchan read: %v", err)
					return
				}

				if n < 8 {
					continue
				}
				raw := readBuf[:n]

				if len(raw) >= 5 && raw[0] == 0xFF && raw[1] == 0xFF && raw[2] == 0xFF && raw[3] == 0xFF {
					continue
				}

				payload, seqNo, err := nc.processPacket(raw)
				if err != nil {
					log.Printf("netchan process: %v", err)
					continue
				}

			if len(payload) == 0 {
				continue
			}
			lastRecv = time.Now()
			msgType := payload[0]

			switch msgType {
			case 0x01: // svc_nop
				continue
			case 0x02: // svc_disconnect
				msg := string(payload[1:])
				log.Printf("netchan svc_disconnect: %s", msg)
				if strings.Contains(msg, "reconnect") || strings.Contains(msg, "REJOIN") {
					return
				}
				sentSendres = false
				sentVModEnable = false
				sentSendents = false
				continue
			case 0x06: // svc_sound
				continue
			case 0x07: // svc_time
				continue
			case 0x08: // svc_print
				msg := string(payload[1:])
				if strings.Contains(msg, "reconnect") {
					log.Printf("server requested reconnect, exiting")
					return
				}
				log.Printf("netchan svc_print: %s", msg)
				continue
			case 0x09: // svc_stufftext
				msg := string(payload[1:])
				if strings.Contains(msg, "reconnect") {
					log.Printf("server requested reconnect, exiting")
					return
				}
				continue
			case 0x0A: // svc_setangle
				continue
			case 0x0B: // svc_serverinfo
				continue
			case 0x0C: // svc_lightstyle
				continue
			case 0x0D: // svc_updateuserinfo
				continue
			case 0x0E: // svc_deltadescription
				continue
			case 0x0F: // svc_clientdata
				continue
			case 0x10: // svc_stopsound
				continue
			case 0x11: // svc_signonnum
				if len(payload) >= 2 {
					signonState = int(payload[1])
					log.Printf("netchan svc_signonnum: %d", signonState)
					switch signonState {
					case 1:
						if !sentSendres {
							if err := nc.sendPacket(encodeStringCmd("sendres"), true); err != nil {
								log.Printf("send sendres failed: %v", err)
							}
							log.Printf(">>> sent sendres")
							sentSendres = true
						}
					case 2:
						if !sentVModEnable {
							if err := nc.sendPacket(encodeStringCmd("VModEnable 1"), true); err != nil {
								log.Printf("send VModEnable failed: %v", err)
							}
							log.Printf(">>> sent VModEnable 1")
							sentVModEnable = true
						}
						if !sentSendents {
							if err := nc.sendPacket(encodeStringCmd("sendents"), true); err != nil {
								log.Printf("send sendents failed: %v", err)
							}
							log.Printf(">>> sent sendents")
							sentSendents = true
						}
					case 3:
						if err := nc.sendPacket(encodeStringCmd("begin"), true); err != nil {
							log.Printf("send begin failed: %v", err)
						}
						log.Printf(">>> sent begin")
					case 4:
						log.Printf("*** FULLY CONNECTED! ***")
						connected = true
					}
				}
				continue
			case 0x12: // svc_choke
				continue
			case 0x13: // svc_resourcelist
				continue
			case 0x14: // svc_newmovevars
				continue
			case 0x15: // svc_resourcerequest
				log.Printf("received resource request, sending empty resource list")
				if err := nc.sendPacket(emptyResourceList(), true); err != nil {
					log.Printf("send resource list failed: %v", err)
				}
				log.Printf(">>> sent clc_resourcelist (empty)")
				if !sentSpawn {
					time.Sleep(300 * time.Millisecond)
					if err := nc.sendPacket(encodeStringCmd("spawn 0 0"), true); err != nil {
						log.Printf("send spawn failed: %v", err)
					}
					log.Printf(">>> sent clc_stringcmd \"spawn 0 0\"")
					sentSpawn = true
				}
				continue
			case 0x17: // svc_customization
				continue
			case 0x18: // svc_filetxferfailed
				continue
			case 0x42: // svc_file (BZ2 compressed user message)
				log.Printf("netchan svc_file(len=%d)", len(payload))
				continue
			}

			log.Printf("netchan: seq=%d msg_type=0x%02x len=%d signon=%d connected=%v",
				seqNo&0x3FFFFFFF, msgType, len(payload), signonState, connected)
			}

			if time.Since(lastRecv) > 15*time.Second {
				log.Printf("netchan: no packets for 15s, reconnecting...")
				return
			}

			if !connected && signonState > 0 && time.Since(lastRecv) > 60*time.Second {
				log.Printf("signon stuck at state %d for 60s, reconnecting...", signonState)
				return
			}

			// Send outgoing packets AFTER processing incoming
			if connected {
				move := buildClcMove(nc.incomingSequence, [3]float32{})
				if err := nc.sendPacket(move, false); err != nil {
					log.Printf("netchan send clc_move failed: %v", err)
					return
				}
			} else if sentNew {
				// Send NOP to keep connection alive during signon
				if time.Since(lastNop) >= 200*time.Millisecond {
					if err := nc.sendPacket(nopPacket(), false); err != nil {
						log.Printf("netchan send nop failed: %v", err)
						return
					}
					lastNop = time.Now()
				}
			}
		}
	}
}

func (nc *netChan) Close() {
	close(nc.done)
}
