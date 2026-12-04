using System.Runtime.InteropServices;
using System.Text;

namespace Lzrc;

internal static class Native
{
    internal const int PublicKeyBytes = 1568;
    internal const int SecretKeyBytes = 3168;
    internal const int FingerprintBytes = 32;

    static Native()
    {
        NativeLibrary.SetDllImportResolver(typeof(Native).Assembly, Resolve);
    }

    private static IntPtr Resolve(string name, System.Reflection.Assembly assembly, DllImportSearchPath? path)
    {
        if (name != "lzrc")
        {
            return IntPtr.Zero;
        }

        string configured = Environment.GetEnvironmentVariable("LZRC_LIBRARY") ?? string.Empty;
        string[] candidates = configured.Length == 0
            ? new[] { "lzrc", "lzrc.dll", "liblzrc.so", "liblzrc.dylib" }
            : new[] { configured };

        foreach (string candidate in candidates)
        {
            if (NativeLibrary.TryLoad(candidate, out IntPtr handle))
            {
                return handle;
            }
        }

        return IntPtr.Zero;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
    internal struct Error
    {
        public int code;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string message;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Buffer
    {
        public IntPtr data;
        public UIntPtr len;

        internal byte[] ToArray()
        {
            int length = checked((int)len);
            if (data == IntPtr.Zero || length == 0)
            {
                return Array.Empty<byte>();
            }
            byte[] result = new byte[length];
            Marshal.Copy(data, result, 0, length);
            lzrc_buffer_free(this);
            return result;
        }
    }

    [DllImport("lzrc", CallingConvention = CallingConvention.Cdecl)]
    internal static extern IntPtr lzrc_version();

    [DllImport("lzrc", CallingConvention = CallingConvention.Cdecl)]
    internal static extern void lzrc_buffer_free(Buffer buffer);

    [DllImport("lzrc", CallingConvention = CallingConvention.Cdecl)]
    internal static extern int lzrc_keypair_generate(IntPtr publicKey, IntPtr secretKey, out Error error);

    [DllImport("lzrc", CallingConvention = CallingConvention.Cdecl)]
    internal static extern int lzrc_public_key_fingerprint(IntPtr publicKey, IntPtr fingerprint, out Error error);

    [DllImport("lzrc", CallingConvention = CallingConvention.Cdecl)]
    internal static extern int lzrc_seal_envelope(IntPtr publicKey, IntPtr plaintext, UIntPtr plaintextLen,
        IntPtr associatedData, UIntPtr associatedDataLen, out Buffer output, out Error error);

    [DllImport("lzrc", CallingConvention = CallingConvention.Cdecl)]
    internal static extern int lzrc_open_envelope(IntPtr secretKey, IntPtr envelope, UIntPtr envelopeLen,
        IntPtr associatedData, UIntPtr associatedDataLen, out Buffer output, out Error error);

    [DllImport("lzrc", CallingConvention = CallingConvention.Cdecl)]
    internal static extern int lzrc_seal_binary_envelope(IntPtr publicKey, IntPtr plaintext, UIntPtr plaintextLen,
        IntPtr associatedData, UIntPtr associatedDataLen, out Buffer output, out Error error);

    [DllImport("lzrc", CallingConvention = CallingConvention.Cdecl)]
    internal static extern int lzrc_open_binary_envelope(IntPtr secretKey, IntPtr binaryEnvelope, UIntPtr binaryEnvelopeLen,
        IntPtr associatedData, UIntPtr associatedDataLen, out Buffer output, out Error error);

    [DllImport("lzrc", CallingConvention = CallingConvention.Cdecl)]
    internal static extern int lzrc_base64_encode(IntPtr data, UIntPtr dataLen, out Buffer output, out Error error);

    [DllImport("lzrc", CallingConvention = CallingConvention.Cdecl)]
    internal static extern int lzrc_base64_decode(IntPtr text, UIntPtr textLen, out Buffer output, out Error error);

    [DllImport("lzrc", CallingConvention = CallingConvention.Cdecl)]
    internal static extern int lzrc_session_initiate(IntPtr publicKey, out Buffer hello,
        out IntPtr session, out Error error);

    [DllImport("lzrc", CallingConvention = CallingConvention.Cdecl)]
    internal static extern int lzrc_session_accept(IntPtr secretKey, IntPtr hello, UIntPtr helloLen,
        out Buffer reply, out IntPtr session, out Error error);

    [DllImport("lzrc", CallingConvention = CallingConvention.Cdecl)]
    internal static extern int lzrc_session_finish(IntPtr session, IntPtr reply, UIntPtr replyLen, out Error error);

    [DllImport("lzrc", CallingConvention = CallingConvention.Cdecl)]
    internal static extern int lzrc_session_send(IntPtr session, IntPtr plaintext, UIntPtr plaintextLen,
        out Buffer record, out Error error);

    [DllImport("lzrc", CallingConvention = CallingConvention.Cdecl)]
    internal static extern int lzrc_session_receive(IntPtr session, IntPtr record, UIntPtr recordLen,
        out Buffer plaintext, out Error error);

    [DllImport("lzrc", CallingConvention = CallingConvention.Cdecl)]
    internal static extern void lzrc_session_free(IntPtr session);
}

public sealed class LzrcException : Exception
{
    public LzrcException(int code, string message) : base($"{message} (lzrc error {code})")
    {
        Code = code;
    }

    public int Code { get; }
}

public static class LzrcLibrary
{
    public static string Version => Marshal.PtrToStringAnsi(Native.lzrc_version()) ?? string.Empty;

    public static (byte[] PublicKey, byte[] SecretKey) GenerateKeyPair()
    {
        byte[] publicKey = new byte[Native.PublicKeyBytes];
        byte[] secretKey = new byte[Native.SecretKeyBytes];
        GCHandle pkHandle = GCHandle.Alloc(publicKey, GCHandleType.Pinned);
        GCHandle skHandle = GCHandle.Alloc(secretKey, GCHandleType.Pinned);
        try
        {
            Check(Native.lzrc_keypair_generate(pkHandle.AddrOfPinnedObject(), skHandle.AddrOfPinnedObject(), out Native.Error error), error);
        }
        finally
        {
            pkHandle.Free();
            skHandle.Free();
        }
        return (publicKey, secretKey);
    }

    public static byte[] Fingerprint(byte[] publicKey)
    {
        byte[] fingerprint = new byte[Native.FingerprintBytes];
        GCHandle pkHandle = GCHandle.Alloc(publicKey, GCHandleType.Pinned);
        GCHandle fpHandle = GCHandle.Alloc(fingerprint, GCHandleType.Pinned);
        try
        {
            Check(Native.lzrc_public_key_fingerprint(pkHandle.AddrOfPinnedObject(), fpHandle.AddrOfPinnedObject(), out Native.Error error), error);
        }
        finally
        {
            pkHandle.Free();
            fpHandle.Free();
        }
        return fingerprint;
    }

    public static byte[] SealEnvelope(byte[] publicKey, byte[] plaintext, byte[] associatedData) =>
        Call(Native.lzrc_seal_envelope, publicKey, plaintext, associatedData);

    public static byte[] OpenEnvelope(byte[] secretKey, byte[] envelope, byte[] associatedData) =>
        Call(Native.lzrc_open_envelope, secretKey, envelope, associatedData);

    public static byte[] SealBinaryEnvelope(byte[] publicKey, byte[] plaintext, byte[] associatedData) =>
        Call(Native.lzrc_seal_binary_envelope, publicKey, plaintext, associatedData);

    public static byte[] OpenBinaryEnvelope(byte[] secretKey, byte[] binaryEnvelope, byte[] associatedData) =>
        Call(Native.lzrc_open_binary_envelope, secretKey, binaryEnvelope, associatedData);

    public static string Base64Encode(byte[] data)
    {
        GCHandle handle = GCHandle.Alloc(data, GCHandleType.Pinned);
        try
        {
            Check(Native.lzrc_base64_encode(handle.AddrOfPinnedObject(), (UIntPtr)data.Length, out Native.Buffer output, out Native.Error error), error);
            return Encoding.ASCII.GetString(output.ToArray());
        }
        finally
        {
            handle.Free();
        }
    }

    public static byte[] Base64Decode(string text)
    {
        IntPtr native = Marshal.StringToCoTaskMemAnsi(text);
        try
        {
            Check(Native.lzrc_base64_decode(native, (UIntPtr)Encoding.ASCII.GetByteCount(text), out Native.Buffer output, out Native.Error error), error);
            return output.ToArray();
        }
        finally
        {
            Marshal.FreeCoTaskMem(native);
        }
    }

    public static Session Initiate(byte[] publicKey)
    {
        GCHandle handle = GCHandle.Alloc(publicKey, GCHandleType.Pinned);
        try
        {
            Check(Native.lzrc_session_initiate(handle.AddrOfPinnedObject(), out Native.Buffer hello, out IntPtr session, out Native.Error error), error);
            return new Session(session, hello.ToArray());
        }
        finally
        {
            handle.Free();
        }
    }

    public static Session Accept(byte[] secretKey, byte[] hello)
    {
        GCHandle secretHandle = GCHandle.Alloc(secretKey, GCHandleType.Pinned);
        GCHandle helloHandle = GCHandle.Alloc(hello, GCHandleType.Pinned);
        try
        {
            Check(Native.lzrc_session_accept(secretHandle.AddrOfPinnedObject(), helloHandle.AddrOfPinnedObject(),
                (UIntPtr)hello.Length, out Native.Buffer reply, out IntPtr session, out Native.Error error), error);
            return new Session(session, reply.ToArray());
        }
        finally
        {
            secretHandle.Free();
            helloHandle.Free();
        }
    }

    private delegate int SealCall(IntPtr first, IntPtr second, UIntPtr secondLength, IntPtr third,
        UIntPtr thirdLength, out Native.Buffer output, out Native.Error error);

    private static byte[] Call(SealCall call, byte[] first, byte[] second, byte[] third)
    {
        GCHandle firstHandle = GCHandle.Alloc(first, GCHandleType.Pinned);
        GCHandle secondHandle = GCHandle.Alloc(second, GCHandleType.Pinned);
        GCHandle thirdHandle = GCHandle.Alloc(third, GCHandleType.Pinned);
        try
        {
            Check(call(firstHandle.AddrOfPinnedObject(), secondHandle.AddrOfPinnedObject(), (UIntPtr)second.Length,
                thirdHandle.AddrOfPinnedObject(), (UIntPtr)third.Length, out Native.Buffer output, out Native.Error error), error);
            return output.ToArray();
        }
        finally
        {
            firstHandle.Free();
            secondHandle.Free();
            thirdHandle.Free();
        }
    }

    private static void Check(int status, Native.Error error)
    {
        if (status != 0)
        {
            throw new LzrcException(error.code, error.message);
        }
    }
}

public sealed class Session : IDisposable
{
    private IntPtr handle;

    internal Session(IntPtr handle, byte[] handshakeMessage)
    {
        this.handle = handle;
        HandshakeMessage = handshakeMessage;
    }

    public byte[] HandshakeMessage { get; }

    public void Finish(byte[] reply)
    {
        EnsureOpen();
        GCHandle replyHandle = GCHandle.Alloc(reply, GCHandleType.Pinned);
        try
        {
            int status = Native.lzrc_session_finish(handle, replyHandle.AddrOfPinnedObject(), (UIntPtr)reply.Length, out Native.Error error);
            Check(status, error);
        }
        finally
        {
            replyHandle.Free();
        }
    }

    public byte[] Send(byte[] plaintext)
    {
        EnsureOpen();
        GCHandle handleValue = GCHandle.Alloc(plaintext, GCHandleType.Pinned);
        try
        {
            int status = Native.lzrc_session_send(handle, handleValue.AddrOfPinnedObject(), (UIntPtr)plaintext.Length,
                out Native.Buffer record, out Native.Error error);
            Check(status, error);
            return record.ToArray();
        }
        finally
        {
            handleValue.Free();
        }
    }

    public byte[] Receive(byte[] record)
    {
        EnsureOpen();
        GCHandle recordHandle = GCHandle.Alloc(record, GCHandleType.Pinned);
        try
        {
            int status = Native.lzrc_session_receive(handle, recordHandle.AddrOfPinnedObject(), (UIntPtr)record.Length,
                out Native.Buffer plaintext, out Native.Error error);
            Check(status, error);
            return plaintext.ToArray();
        }
        finally
        {
            recordHandle.Free();
        }
    }

    public void Dispose()
    {
        if (handle != IntPtr.Zero)
        {
            Native.lzrc_session_free(handle);
            handle = IntPtr.Zero;
        }
    }

    private void EnsureOpen()
    {
        if (handle == IntPtr.Zero)
        {
            throw new ObjectDisposedException(nameof(Session));
        }
    }

    private static void Check(int status, Native.Error error)
    {
        if (status != 0)
        {
            throw new LzrcException(error.code, error.message);
        }
    }
}
