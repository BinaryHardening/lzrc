import unittest

from lzrc import Lzrc, LzrcException


class BindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = Lzrc()

    def test_envelope_round_trip(self):
        public_key, secret_key = self.library.keypair_generate()
        self.assertEqual(len(public_key), 1568)
        self.assertEqual(len(secret_key), 3168)
        message = b"protected configuration"
        context = b"release-2026"
        envelope = self.library.seal_envelope(public_key, message, context)
        self.assertEqual(self.library.open_envelope(secret_key, envelope, context), message)
        with self.assertRaises(LzrcException):
            self.library.open_envelope(secret_key, envelope, b"other")

    def test_binary_envelope_round_trip(self):
        public_key, secret_key = self.library.keypair_generate()
        message = bytes([0x5a]) * 70000
        sealed = self.library.seal_binary_envelope(public_key, message, b".text")
        self.assertEqual(self.library.open_binary_envelope(secret_key, sealed, b".text"), message)
        encoded = self.library.base64_encode(sealed)
        self.assertEqual(self.library.base64_decode(encoded), sealed)

    def test_session_round_trip(self):
        public_key, secret_key = self.library.keypair_generate()
        with self.library.initiate(public_key) as initiator:
            with self.library.accept(secret_key, initiator.handshake_message) as responder:
                initiator.finish(responder.handshake_message)
                record = initiator.send(b"command")
                self.assertEqual(responder.receive(record), b"command")


if __name__ == "__main__":
    unittest.main()
