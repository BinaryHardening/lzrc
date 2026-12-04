using Lzrc;

static void Assert(bool condition, string message)
{
    if (!condition)
    {
        throw new Exception(message);
    }
}

(byte[] PublicKey, byte[] SecretKey) pair = LzrcLibrary.GenerateKeyPair();
Assert(pair.PublicKey.Length == 1568, "public key length");
Assert(pair.SecretKey.Length == 3168, "secret key length");

byte[] message = "protected configuration"u8.ToArray();
byte[] context = "release-2026"u8.ToArray();
byte[] envelope = LzrcLibrary.SealEnvelope(pair.PublicKey, message, context);
byte[] opened = LzrcLibrary.OpenEnvelope(pair.SecretKey, envelope, context);
Assert(opened.SequenceEqual(message), "envelope round trip");

try
{
    LzrcLibrary.OpenEnvelope(pair.SecretKey, envelope, "other"u8.ToArray());
    throw new Exception("wrong context was accepted");
}
catch (LzrcException)
{
}

byte[] binaryEnvelope = LzrcLibrary.SealBinaryEnvelope(pair.PublicKey, new byte[70000], ".text"u8.ToArray());
byte[] binaryEnvelopeOpened = LzrcLibrary.OpenBinaryEnvelope(pair.SecretKey, binaryEnvelope, ".text"u8.ToArray());
Assert(binaryEnvelopeOpened.Length == 70000, "binary envelope round trip");

string encoded = LzrcLibrary.Base64Encode(envelope);
Assert(LzrcLibrary.Base64Decode(encoded).SequenceEqual(envelope), "base64 round trip");

using Session initiator = LzrcLibrary.Initiate(pair.PublicKey);
using Session responder = LzrcLibrary.Accept(pair.SecretKey, initiator.HandshakeMessage);
initiator.Finish(responder.HandshakeMessage);
byte[] record = initiator.Send("command"u8.ToArray());
Assert(responder.Receive(record).SequenceEqual("command"u8.ToArray()), "session round trip");

Console.WriteLine("csharp bindings ok");
