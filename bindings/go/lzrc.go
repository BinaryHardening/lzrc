package lzrc

/*
#cgo CFLAGS: -I${SRCDIR}/../../include
#cgo linux LDFLAGS: -L${SRCDIR}/../../build -llzrc_static -lstdc++ -lpthread
#cgo darwin LDFLAGS: -L${SRCDIR}/../../build -llzrc_static -lc++
#cgo windows LDFLAGS: -L${SRCDIR}/../../build/Release -llzrc_static -lbcrypt -lws2_32
#include <stdlib.h>
#include <lzrc/lzrc.h>
*/
import "C"

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"
)

const (
	PublicKeyBytes  = int(C.LZRC_PUBLIC_KEY_BYTES)
	SecretKeyBytes  = int(C.LZRC_SECRET_KEY_BYTES)
	SharedKeyBytes  = int(C.LZRC_SHARED_SECRET_BYTES)
	SeedBytes       = int(C.LZRC_SEED_BYTES)
)

// Error describes a failure reported by the native library.
type Error struct {
	Code    int32
	Message string
}

func (e Error) Error() string {
	return fmt.Sprintf("lzrc error %d: %s", e.Code, e.Message)
}

func readError(value C.lzrc_error) error {
	if value.code == 0 {
		return nil
	}
	return Error{
		Code:    int32(value.code),
		Message: C.GoString(&value.message[0]),
	}
}

func bytePointer(value []byte) *C.uint8_t {
	if len(value) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(&value[0]))
}

func copyBuffer(value C.lzrc_buffer) []byte {
	if value.data == nil || value.len == 0 {
		return []byte{}
	}
	result := C.GoBytes(unsafe.Pointer(value.data), C.int(value.len))
	C.lzrc_buffer_free(value)
	return result
}

// Version returns the native library version string.
func Version() string {
	return C.GoString(C.lzrc_version())
}

// GenerateKeyPair creates an ML-KEM-1024 key pair.
func GenerateKeyPair() ([]byte, []byte, error) {
	publicKey := make([]byte, PublicKeyBytes)
	secretKey := make([]byte, SecretKeyBytes)
	var errorValue C.lzrc_error
	status := C.lzrc_keypair_generate(
		bytePointer(publicKey),
		bytePointer(secretKey),
		&errorValue,
	)
	if status != 0 {
		return nil, nil, readError(errorValue)
	}
	return publicKey, secretKey, nil
}

// Fingerprint returns the SHA-256 fingerprint of an encapsulation key.
func Fingerprint(publicKey []byte) ([]byte, error) {
	result := make([]byte, SharedKeyBytes)
	var errorValue C.lzrc_error
	status := C.lzrc_public_key_fingerprint(
		bytePointer(publicKey),
		bytePointer(result),
		&errorValue,
	)
	if status != 0 {
		return nil, readError(errorValue)
	}
	return result, nil
}

// SealEnvelope encrypts a small message for a recipient.
func SealEnvelope(publicKey, plaintext, associatedData []byte) ([]byte, error) {
	var output C.lzrc_buffer
	var errorValue C.lzrc_error
	status := C.lzrc_seal_envelope(
		bytePointer(publicKey),
		bytePointer(plaintext),
		C.size_t(len(plaintext)),
		bytePointer(associatedData),
		C.size_t(len(associatedData)),
		&output,
		&errorValue,
	)
	if status != 0 {
		return nil, readError(errorValue)
	}
	return copyBuffer(output), nil
}

// OpenEnvelope decrypts an envelope with the recipient secret key.
func OpenEnvelope(secretKey, envelope, associatedData []byte) ([]byte, error) {
	var output C.lzrc_buffer
	var errorValue C.lzrc_error
	status := C.lzrc_open_envelope(
		bytePointer(secretKey),
		bytePointer(envelope),
		C.size_t(len(envelope)),
		bytePointer(associatedData),
		C.size_t(len(associatedData)),
		&output,
		&errorValue,
	)
	if status != 0 {
		return nil, readError(errorValue)
	}
	return copyBuffer(output), nil
}

// SealBinaryEnvelope encrypts a binary envelope as chunked authenticated records.
func SealBinaryEnvelope(publicKey, plaintext, associatedData []byte) ([]byte, error) {
	var output C.lzrc_buffer
	var errorValue C.lzrc_error
	status := C.lzrc_seal_binary_envelope(
		bytePointer(publicKey),
		bytePointer(plaintext),
		C.size_t(len(plaintext)),
		bytePointer(associatedData),
		C.size_t(len(associatedData)),
		&output,
		&errorValue,
	)
	if status != 0 {
		return nil, readError(errorValue)
	}
	return copyBuffer(output), nil
}

// OpenBinaryEnvelope decrypts a chunked binary envelope.
func OpenBinaryEnvelope(secretKey, binaryEnvelope, associatedData []byte) ([]byte, error) {
	var output C.lzrc_buffer
	var errorValue C.lzrc_error
	status := C.lzrc_open_binary_envelope(
		bytePointer(secretKey),
		bytePointer(binaryEnvelope),
		C.size_t(len(binaryEnvelope)),
		bytePointer(associatedData),
		C.size_t(len(associatedData)),
		&output,
		&errorValue,
	)
	if status != 0 {
		return nil, readError(errorValue)
	}
	return copyBuffer(output), nil
}

// Base64Encode encodes bytes as base64 text.
func Base64Encode(value []byte) (string, error) {
	var output C.lzrc_buffer
	var errorValue C.lzrc_error
	status := C.lzrc_base64_encode(bytePointer(value), C.size_t(len(value)), &output, &errorValue)
	if status != 0 {
		return "", readError(errorValue)
	}
	return string(copyBuffer(output)), nil
}

// Base64Decode decodes base64 text into bytes.
func Base64Decode(value string) ([]byte, error) {
	text := C.CString(value)
	defer C.free(unsafe.Pointer(text))
	var output C.lzrc_buffer
	var errorValue C.lzrc_error
	status := C.lzrc_base64_decode(text, C.size_t(len(value)), &output, &errorValue)
	if status != 0 {
		return nil, readError(errorValue)
	}
	return copyBuffer(output), nil
}

// Session is an established LZRC session.
type Session struct {
	handle *C.lzrc_session
}

func newSession(handle *C.lzrc_session) *Session {
	result := &Session{handle: handle}
	runtime.SetFinalizer(result, func(value *Session) { value.Close() })
	return result
}

// Initiate starts a one-way authenticated session from the initiator side.
func Initiate(publicKey []byte) (*Session, []byte, error) {
	var hello C.lzrc_buffer
	var handle *C.lzrc_session
	var errorValue C.lzrc_error
	status := C.lzrc_session_initiate(bytePointer(publicKey), &hello, &handle, &errorValue)
	if status != 0 {
		return nil, nil, readError(errorValue)
	}
	return newSession(handle), copyBuffer(hello), nil
}

// Accept completes the responder side of a handshake.
func Accept(secretKey, hello []byte) (*Session, []byte, error) {
	var reply C.lzrc_buffer
	var handle *C.lzrc_session
	var errorValue C.lzrc_error
	status := C.lzrc_session_accept(
		bytePointer(secretKey),
		bytePointer(hello),
		C.size_t(len(hello)),
		&reply,
		&handle,
		&errorValue,
	)
	if status != 0 {
		return nil, nil, readError(errorValue)
	}
	return newSession(handle), copyBuffer(reply), nil
}

// Finish verifies the responder confirmation on the initiator side.
func (session *Session) Finish(reply []byte) error {
	if session.handle == nil {
		return ErrClosed
	}
	var errorValue C.lzrc_error
	status := C.lzrc_session_finish(
		session.handle,
		bytePointer(reply),
		C.size_t(len(reply)),
		&errorValue,
	)
	if status != 0 {
		return readError(errorValue)
	}
	return nil
}

// Send encrypts one record. Sequence numbers are enforced by the native library.
func (session *Session) Send(plaintext []byte) ([]byte, error) {
	var record C.lzrc_buffer
	var errorValue C.lzrc_error
	status := C.lzrc_session_send(
		session.handle,
		bytePointer(plaintext),
		C.size_t(len(plaintext)),
		&record,
		&errorValue,
	)
	if status != 0 {
		return nil, readError(errorValue)
	}
	return copyBuffer(record), nil
}

// Receive authenticates and decrypts one record.
func (session *Session) Receive(record []byte) ([]byte, error) {
	var plaintext C.lzrc_buffer
	var errorValue C.lzrc_error
	status := C.lzrc_session_receive(
		session.handle,
		bytePointer(record),
		C.size_t(len(record)),
		&plaintext,
		&errorValue,
	)
	if status != 0 {
		return nil, readError(errorValue)
	}
	return copyBuffer(plaintext), nil
}

// Close releases the native session handle.
func (session *Session) Close() {
	if session.handle != nil {
		C.lzrc_session_free(session.handle)
		session.handle = nil
	}
}

// ErrClosed is returned when a session has already been released.
var ErrClosed = errors.New("lzrc session is closed")
