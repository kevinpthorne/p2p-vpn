package vpn

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"sync/atomic"
)

func InitCipher(key []byte) error {
	if len(key) == 0 {
		return nil
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	dataAEAD = gcm

	// Initialize salt with random 4 bytes
	var salt [4]byte
	if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
		return err
	}
	nonceSalt = binary.BigEndian.Uint32(salt[:])
	return nil
}

func writeFrame(w io.Writer, payload []byte, key []byte, txBytes *uint64) error {
	var nonce, ciphertext []byte
	if dataAEAD != nil {
		seq := atomic.AddUint64(&nonceSeq, 1)
		nonce = make([]byte, 12)
		binary.BigEndian.PutUint32(nonce[0:4], nonceSalt)
		binary.BigEndian.PutUint64(nonce[4:12], seq)
		ciphertext = dataAEAD.Seal(nil, nonce, payload, nil)
	} else {
		ciphertext = payload
	}

	totalLen := len(nonce) + len(ciphertext)
	if totalLen > 65535 {
		return fmt.Errorf("packet size exceeds frame maximum: %d", totalLen)
	}

	header := make([]byte, 2+len(nonce))
	binary.BigEndian.PutUint16(header[0:2], uint16(totalLen))
	copy(header[2:], nonce)

	if _, err := w.Write(header); err != nil {
		return err
	}
	if _, err := w.Write(ciphertext); err != nil {
		return err
	}
	if txBytes != nil {
		atomic.AddUint64(txBytes, uint64(len(payload)))
	}
	return nil
}

func ReadFrame(r io.Reader, key []byte, rxBytes *uint64) ([]byte, error) {
	lenBuf := make([]byte, 2)
	if _, err := io.ReadFull(r, lenBuf); err != nil {
		return nil, err
	}
	totalLen := binary.BigEndian.Uint16(lenBuf)

	nonceSize := 0
	if dataAEAD != nil {
		nonceSize = 12 // Standard AES-GCM nonce size
	}

	if int(totalLen) < nonceSize {
		return nil, fmt.Errorf("frame size %d too small for nonce", totalLen)
	}

	buf := make([]byte, totalLen)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}

	var payload []byte
	var err error
	if dataAEAD != nil {
		nonce := buf[:nonceSize]
		ciphertext := buf[nonceSize:]
		payload, err = dataAEAD.Open(nil, nonce, ciphertext, nil)
	} else {
		payload, err = buf, nil
	}

	if err == nil {
		if rxBytes != nil {
			atomic.AddUint64(rxBytes, uint64(len(payload)))
		}
	}
	return payload, err
}
