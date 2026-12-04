"""ctypes bindings for the LZRC-MLKEM C ABI."""

import ctypes
import os
from pathlib import Path

PUBLIC_KEY_BYTES = 1568
SECRET_KEY_BYTES = 3168
SHARED_SECRET_BYTES = 32
SEED_BYTES = 64


class LzrcError(ctypes.Structure):
    _fields_ = [("code", ctypes.c_int32), ("message", ctypes.c_char * 256)]


class LzrcBuffer(ctypes.Structure):
    _fields_ = [("data", ctypes.POINTER(ctypes.c_uint8)), ("len", ctypes.c_size_t)]


class LzrcException(Exception):
    def __init__(self, code, message):
        super().__init__(f"{message} (lzrc error {code})")
        self.code = code


def _library_path():
    configured = os.environ.get("LZRC_LIBRARY")
    if configured:
        return configured
    root = Path(__file__).resolve().parent.parent.parent
    candidates = [
        root / "build" / "Release" / "lzrc.dll",
        root / "build" / "liblzrc.so",
        root / "build" / "liblzrc.dylib",
        root / "build" / "Debug" / "lzrc.dll",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    raise FileNotFoundError("LZRC_LIBRARY is not set and no built library was found")


class Lzrc:
    def __init__(self, path=None):
        self._library = ctypes.CDLL(path or _library_path())
        self._declare()

    def _declare(self):
        library = self._library
        buffer_pointer = ctypes.POINTER(LzrcBuffer)
        error_pointer = ctypes.POINTER(LzrcError)
        session_pointer = ctypes.c_void_p
        byte_pointer = ctypes.POINTER(ctypes.c_uint8)

        library.lzrc_version.restype = ctypes.c_char_p
        library.lzrc_buffer_free.argtypes = [LzrcBuffer]
        library.lzrc_buffer_free.restype = None
        library.lzrc_keypair_generate.argtypes = [byte_pointer, byte_pointer, error_pointer]
        library.lzrc_keypair_generate.restype = ctypes.c_int32
        library.lzrc_public_key_fingerprint.argtypes = [byte_pointer, byte_pointer, error_pointer]
        library.lzrc_public_key_fingerprint.restype = ctypes.c_int32

        sealed_signature = [byte_pointer, byte_pointer, ctypes.c_size_t, byte_pointer,
                            ctypes.c_size_t, buffer_pointer, error_pointer]
        for name in ("lzrc_seal_envelope", "lzrc_open_envelope", "lzrc_seal_binary_envelope", "lzrc_open_binary_envelope"):
            function = getattr(library, name)
            function.argtypes = sealed_signature
            function.restype = ctypes.c_int32

        library.lzrc_base64_encode.argtypes = [byte_pointer, ctypes.c_size_t, buffer_pointer, error_pointer]
        library.lzrc_base64_encode.restype = ctypes.c_int32
        library.lzrc_base64_decode.argtypes = [ctypes.c_char_p, ctypes.c_size_t, buffer_pointer, error_pointer]
        library.lzrc_base64_decode.restype = ctypes.c_int32

        library.lzrc_session_initiate.argtypes = [byte_pointer, buffer_pointer,
                                                   ctypes.POINTER(session_pointer), error_pointer]
        library.lzrc_session_initiate.restype = ctypes.c_int32
        library.lzrc_session_accept.argtypes = [byte_pointer, byte_pointer, ctypes.c_size_t,
                                                 buffer_pointer, ctypes.POINTER(session_pointer), error_pointer]
        library.lzrc_session_accept.restype = ctypes.c_int32
        library.lzrc_session_finish.argtypes = [session_pointer, byte_pointer, ctypes.c_size_t, error_pointer]
        library.lzrc_session_finish.restype = ctypes.c_int32
        library.lzrc_session_send.argtypes = [session_pointer, byte_pointer, ctypes.c_size_t,
                                               buffer_pointer, error_pointer]
        library.lzrc_session_send.restype = ctypes.c_int32
        library.lzrc_session_receive.argtypes = [session_pointer, byte_pointer, ctypes.c_size_t,
                                                  buffer_pointer, error_pointer]
        library.lzrc_session_receive.restype = ctypes.c_int32
        library.lzrc_session_free.argtypes = [session_pointer]
        library.lzrc_session_free.restype = None

    @property
    def version(self):
        return self._library.lzrc_version().decode()

    @staticmethod
    def _check(status, error):
        if status != 0:
            raise LzrcException(error.code, error.message.decode(errors="replace"))

    @staticmethod
    def _buffer(value):
        result = bytes(value)
        if not result:
            return None, (ctypes.c_uint8 * 0)()
        return (ctypes.c_uint8 * len(result)).from_buffer_copy(result), result

    def _owned(self, value):
        result = ctypes.string_at(value.data, value.len) if value.data else b""
        self._library.lzrc_buffer_free(value)
        return result

    @staticmethod
    def _error():
        return LzrcError()

    def keypair_generate(self):
        public_key = (ctypes.c_uint8 * PUBLIC_KEY_BYTES)()
        secret_key = (ctypes.c_uint8 * SECRET_KEY_BYTES)()
        error = LzrcError()
        self._check(self._library.lzrc_keypair_generate(public_key, secret_key, ctypes.byref(error)), error)
        return bytes(public_key), bytes(secret_key)

    def fingerprint(self, public_key):
        data, _ = self._buffer(public_key)
        result = (ctypes.c_uint8 * SHARED_SECRET_BYTES)()
        error = LzrcError()
        self._check(self._library.lzrc_public_key_fingerprint(data, result, ctypes.byref(error)), error)
        return bytes(result)

    def _seal(self, name, public_key, plaintext, associated_data):
        public_data, _ = self._buffer(public_key)
        plaintext_data, _ = self._buffer(plaintext)
        context_data, _ = self._buffer(associated_data)
        output = LzrcBuffer()
        error = LzrcError()
        status = getattr(self._library, name)(
            public_data, plaintext_data, len(plaintext), context_data, len(associated_data),
            ctypes.byref(output), ctypes.byref(error))
        self._check(status, error)
        return self._owned(output)

    def _open(self, name, secret_key, sealed, associated_data):
        secret_data, _ = self._buffer(secret_key)
        sealed_data, _ = self._buffer(sealed)
        context_data, _ = self._buffer(associated_data)
        output = LzrcBuffer()
        error = LzrcError()
        status = getattr(self._library, name)(
            secret_data, sealed_data, len(sealed), context_data, len(associated_data),
            ctypes.byref(output), ctypes.byref(error))
        self._check(status, error)
        return self._owned(output)

    def seal_envelope(self, public_key, plaintext, associated_data=b""):
        return self._seal("lzrc_seal_envelope", public_key, plaintext, associated_data)

    def open_envelope(self, secret_key, envelope, associated_data=b""):
        return self._open("lzrc_open_envelope", secret_key, envelope, associated_data)

    def seal_binary_envelope(self, public_key, plaintext, associated_data=b""):
        return self._seal("lzrc_seal_binary_envelope", public_key, plaintext, associated_data)

    def open_binary_envelope(self, secret_key, binary_envelope, associated_data=b""):
        return self._open("lzrc_open_binary_envelope", secret_key, binary_envelope, associated_data)

    def base64_encode(self, data):
        source, _ = self._buffer(data)
        output = LzrcBuffer()
        error = LzrcError()
        self._check(self._library.lzrc_base64_encode(source, len(data), ctypes.byref(output), ctypes.byref(error)), error)
        return self._owned(output).decode()

    def base64_decode(self, text):
        output = LzrcBuffer()
        error = LzrcError()
        encoded = text.encode()
        self._check(self._library.lzrc_base64_decode(encoded, len(encoded), ctypes.byref(output), ctypes.byref(error)), error)
        return self._owned(output)

    def initiate(self, public_key):
        data, _ = self._buffer(public_key)
        hello = LzrcBuffer()
        handle = ctypes.c_void_p()
        error = LzrcError()
        self._check(self._library.lzrc_session_initiate(data, ctypes.byref(hello),
                                                        ctypes.byref(handle), ctypes.byref(error)), error)
        return Session(self, handle, self._owned(hello))

    def accept(self, secret_key, hello):
        secret_data, _ = self._buffer(secret_key)
        hello_data, _ = self._buffer(hello)
        reply = LzrcBuffer()
        handle = ctypes.c_void_p()
        error = LzrcError()
        self._check(self._library.lzrc_session_accept(
            secret_data, hello_data, len(hello), ctypes.byref(reply),
            ctypes.byref(handle), ctypes.byref(error)), error)
        return Session(self, handle, self._owned(reply))


class Session:
    def __init__(self, library, handle, handshake_message):
        self._library = library
        self._handle = handle
        self.handshake_message = handshake_message

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()

    def close(self):
        if self._handle:
            self._library._library.lzrc_session_free(self._handle)
            self._handle = ctypes.c_void_p()

    def __del__(self):
        self.close()

    def finish(self, reply):
        data, _ = self._library._buffer(reply)
        error = LzrcError()
        self._library._check(self._library._library.lzrc_session_finish(
            self._handle, data, len(reply), ctypes.byref(error)), error)

    def send(self, plaintext):
        data, _ = self._library._buffer(plaintext)
        output = LzrcBuffer()
        error = LzrcError()
        self._library._check(self._library._library.lzrc_session_send(
            self._handle, data, len(plaintext), ctypes.byref(output), ctypes.byref(error)), error)
        return self._library._owned(output)

    def receive(self, record):
        data, _ = self._library._buffer(record)
        output = LzrcBuffer()
        error = LzrcError()
        self._library._check(self._library._library.lzrc_session_receive(
            self._handle, data, len(record), ctypes.byref(output), ctypes.byref(error)), error)
        return self._library._owned(output)
