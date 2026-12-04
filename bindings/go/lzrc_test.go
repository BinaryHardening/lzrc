package lzrc

import (
	"bytes"
	"testing"
)

func TestEnvelopeRoundTrip(t *testing.T) {
	publicKey, secretKey, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("build configuration")
	context := []byte("release-2026")
	envelope, err := SealEnvelope(publicKey, message, context)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := OpenEnvelope(secretKey, envelope, context)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened, message) {
		t.Fatalf("opened message differs")
	}
	if _, err = OpenEnvelope(secretKey, envelope, []byte("other")); err == nil {
		t.Fatal("wrong context was accepted")
	}
}

func TestBinaryEnvelopeRoundTrip(t *testing.T) {
	publicKey, secretKey, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	message := bytes.Repeat([]byte{0x5a}, 70000)
	sealed, err := SealBinaryEnvelope(publicKey, message, []byte(".text"))
	if err != nil {
		t.Fatal(err)
	}
	opened, err := OpenBinaryEnvelope(secretKey, sealed, []byte(".text"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened, message) {
		t.Fatalf("opened binary envelope differs")
	}
	encoded, err := Base64Encode(sealed)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Base64Decode(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded, sealed) {
		t.Fatalf("base64 round trip differs")
	}
}

func TestSessionRoundTrip(t *testing.T) {
	publicKey, secretKey, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	initiator, hello, err := Initiate(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	defer initiator.Close()
	responder, reply, err := Accept(secretKey, hello)
	if err != nil {
		t.Fatal(err)
	}
	defer responder.Close()
	if err = initiator.Finish(reply); err != nil {
		t.Fatal(err)
	}
	record, err := initiator.Send([]byte("command"))
	if err != nil {
		t.Fatal(err)
	}
	opened, err := responder.Receive(record)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened, []byte("command")) {
		t.Fatalf("session message differs")
	}
}
