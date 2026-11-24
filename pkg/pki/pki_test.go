package pki

import (
	"bytes"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

func TestParsePublicKeyPEMAndDiskWrapper(t *testing.T) {
	pub, _, err := GenerateCAKeys()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := pub.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "ML-DSA-87 PUBLIC KEY", Bytes: raw})
	for _, input := range [][]byte{raw, encoded} {
		parsed, err := ParsePublicKeyPEM(input)
		if err != nil {
			t.Fatal(err)
		}
		got, err := parsed.MarshalBinary()
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("parsed CA differs: %v", err)
		}
	}
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPublicKeyBytes(path); err != nil {
		t.Fatal(err)
	}
	for _, malformed := range [][]byte{nil, []byte("invalid CA"), pem.EncodeToMemory(&pem.Block{Type: "ML-DSA-87 PUBLIC KEY", Bytes: []byte("short")})} {
		if _, err := ParsePublicKeyPEM(malformed); err == nil {
			t.Fatal("accepted malformed CA")
		}
	}
}

func TestValidateNodeSignature(t *testing.T) {
	raw := make([]byte, mldsa87.SignatureSize)
	base := pem.EncodeToMemory(&pem.Block{Type: "ML-DSA-87 SIGNATURE", Bytes: raw})
	routing := pem.EncodeToMemory(&pem.Block{Type: "ML-DSA-87 ROUTING SIGNATURE", Bytes: raw})
	dual := append(append([]byte(nil), base...), routing...)
	for _, valid := range [][]byte{base, routing, dual, []byte(hex.EncodeToString(raw))} {
		if err := ValidateNodeSignature(valid); err != nil {
			t.Fatalf("rejected structurally valid signature: %v", err)
		}
	}
	for name, invalid := range map[string][]byte{
		"empty":                nil,
		"raw-binary":           raw,
		"short-hex":            []byte("0102"),
		"short-pem":            pem.EncodeToMemory(&pem.Block{Type: "ML-DSA-87 SIGNATURE", Bytes: []byte("short")}),
		"wrong-type":           pem.EncodeToMemory(&pem.Block{Type: "OTHER", Bytes: raw}),
		"trailing-junk":        append(append([]byte(nil), dual...), []byte("unrecognized trailing content")...),
		"invalid-second-block": append(append([]byte(nil), base...), pem.EncodeToMemory(&pem.Block{Type: "OTHER", Bytes: raw})...),
	} {
		t.Run(name, func(t *testing.T) {
			if err := ValidateNodeSignature(invalid); err == nil {
				t.Fatal("accepted malformed signature")
			}
		})
	}
}
