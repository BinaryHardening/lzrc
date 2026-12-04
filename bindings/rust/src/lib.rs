use std::ffi::{c_char, CStr};
use std::fmt;
use std::ptr;

pub const PUBLIC_KEY_BYTES: usize = 1568;
pub const SECRET_KEY_BYTES: usize = 3168;
pub const SHARED_SECRET_BYTES: usize = 32;
pub const SEED_BYTES: usize = 64;

#[repr(C)]
struct LzrcError {
    code: i32,
    message: [c_char; 256],
}

#[derive(Clone, Copy)]
#[repr(C)]
struct LzrcBuffer {
    data: *mut u8,
    len: usize,
}

#[repr(C)]
struct LzrcSession {
    _private: [u8; 0],
}

extern "C" {
    fn lzrc_version() -> *const c_char;
    fn lzrc_buffer_free(buffer: LzrcBuffer);
    fn lzrc_keypair_generate(public_key: *mut u8, secret_key: *mut u8, error: *mut LzrcError) -> i32;
    fn lzrc_public_key_fingerprint(
        public_key: *const u8,
        fingerprint: *mut u8,
        error: *mut LzrcError,
    ) -> i32;
    fn lzrc_seal_envelope(
        public_key: *const u8,
        plaintext: *const u8,
        plaintext_len: usize,
        associated_data: *const u8,
        associated_data_len: usize,
        output: *mut LzrcBuffer,
        error: *mut LzrcError,
    ) -> i32;
    fn lzrc_open_envelope(
        secret_key: *const u8,
        envelope: *const u8,
        envelope_len: usize,
        associated_data: *const u8,
        associated_data_len: usize,
        output: *mut LzrcBuffer,
        error: *mut LzrcError,
    ) -> i32;
    fn lzrc_seal_binary_envelope(
        public_key: *const u8,
        plaintext: *const u8,
        plaintext_len: usize,
        associated_data: *const u8,
        associated_data_len: usize,
        output: *mut LzrcBuffer,
        error: *mut LzrcError,
    ) -> i32;
    fn lzrc_open_binary_envelope(
        secret_key: *const u8,
        sealed_binary_envelope: *const u8,
        sealed_len: usize,
        associated_data: *const u8,
        associated_data_len: usize,
        output: *mut LzrcBuffer,
        error: *mut LzrcError,
    ) -> i32;
    fn lzrc_base64_encode(
        data: *const u8,
        data_len: usize,
        output: *mut LzrcBuffer,
        error: *mut LzrcError,
    ) -> i32;
    fn lzrc_base64_decode(
        text: *const c_char,
        text_len: usize,
        output: *mut LzrcBuffer,
        error: *mut LzrcError,
    ) -> i32;
    fn lzrc_session_initiate(
        public_key: *const u8,
        hello: *mut LzrcBuffer,
        session: *mut *mut LzrcSession,
        error: *mut LzrcError,
    ) -> i32;
    fn lzrc_session_accept(
        secret_key: *const u8,
        hello: *const u8,
        hello_len: usize,
        reply: *mut LzrcBuffer,
        session: *mut *mut LzrcSession,
        error: *mut LzrcError,
    ) -> i32;
    fn lzrc_session_finish(
        session: *mut LzrcSession,
        reply: *const u8,
        reply_len: usize,
        error: *mut LzrcError,
    ) -> i32;
    fn lzrc_session_send(
        session: *mut LzrcSession,
        plaintext: *const u8,
        plaintext_len: usize,
        record: *mut LzrcBuffer,
        error: *mut LzrcError,
    ) -> i32;
    fn lzrc_session_receive(
        session: *mut LzrcSession,
        record: *const u8,
        record_len: usize,
        plaintext: *mut LzrcBuffer,
        error: *mut LzrcError,
    ) -> i32;
    fn lzrc_session_free(session: *mut LzrcSession);
}

#[derive(Debug, Clone)]
pub struct Error {
    pub code: i32,
    pub message: String,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "lzrc error {}: {}", self.code, self.message)
    }
}

impl std::error::Error for Error {}

fn read_error(error: &LzrcError) -> Error {
    let message = unsafe { CStr::from_ptr(error.message.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    Error {
        code: error.code,
        message,
    }
}

struct OwnedBuffer(LzrcBuffer);

impl OwnedBuffer {
    fn take(value: LzrcBuffer) -> Self {
        Self(value)
    }

    fn bytes(&self) -> Vec<u8> {
        unsafe { std::slice::from_raw_parts(self.0.data, self.0.len).to_vec() }
    }
}

impl Drop for OwnedBuffer {
    fn drop(&mut self) {
        unsafe { lzrc_buffer_free(self.0) }
    }
}

pub fn version() -> &'static str {
    unsafe { CStr::from_ptr(lzrc_version()).to_str().unwrap_or("unknown") }
}

pub fn generate_keypair() -> Result<(Vec<u8>, Vec<u8>), Error> {
    let mut public_key = vec![0u8; PUBLIC_KEY_BYTES];
    let mut secret_key = vec![0u8; SECRET_KEY_BYTES];
    let mut error = LzrcError {
        code: 0,
        message: [0; 256],
    };
    let status = unsafe {
        lzrc_keypair_generate(
            public_key.as_mut_ptr(),
            secret_key.as_mut_ptr(),
            &mut error,
        )
    };
    if status != 0 {
        return Err(read_error(&error));
    }
    Ok((public_key, secret_key))
}

pub fn fingerprint(public_key: &[u8]) -> Result<[u8; SHARED_SECRET_BYTES], Error> {
    let mut result = [0u8; SHARED_SECRET_BYTES];
    let mut error = LzrcError {
        code: 0,
        message: [0; 256],
    };
    let status = unsafe {
        lzrc_public_key_fingerprint(public_key.as_ptr(), result.as_mut_ptr(), &mut error)
    };
    if status != 0 {
        return Err(read_error(&error));
    }
    Ok(result)
}

fn seal(
    function: unsafe extern "C" fn(
        *const u8,
        *const u8,
        usize,
        *const u8,
        usize,
        *mut LzrcBuffer,
        *mut LzrcError,
    ) -> i32,
    public_key: &[u8],
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut output = LzrcBuffer {
        data: ptr::null_mut(),
        len: 0,
    };
    let mut error = LzrcError {
        code: 0,
        message: [0; 256],
    };
    let status = unsafe {
        function(
            public_key.as_ptr(),
            plaintext.as_ptr(),
            plaintext.len(),
            associated_data.as_ptr(),
            associated_data.len(),
            &mut output,
            &mut error,
        )
    };
    if status != 0 {
        return Err(read_error(&error));
    }
    Ok(OwnedBuffer::take(output).bytes())
}

fn open(
    function: unsafe extern "C" fn(
        *const u8,
        *const u8,
        usize,
        *const u8,
        usize,
        *mut LzrcBuffer,
        *mut LzrcError,
    ) -> i32,
    secret_key: &[u8],
    sealed: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut output = LzrcBuffer {
        data: ptr::null_mut(),
        len: 0,
    };
    let mut error = LzrcError {
        code: 0,
        message: [0; 256],
    };
    let status = unsafe {
        function(
            secret_key.as_ptr(),
            sealed.as_ptr(),
            sealed.len(),
            associated_data.as_ptr(),
            associated_data.len(),
            &mut output,
            &mut error,
        )
    };
    if status != 0 {
        return Err(read_error(&error));
    }
    Ok(OwnedBuffer::take(output).bytes())
}

pub fn seal_envelope(
    public_key: &[u8],
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, Error> {
    seal(
        lzrc_seal_envelope,
        public_key,
        plaintext,
        associated_data,
    )
}

pub fn open_envelope(
    secret_key: &[u8],
    envelope: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, Error> {
    open(
        lzrc_open_envelope,
        secret_key,
        envelope,
        associated_data,
    )
}

pub fn seal_binary_envelope(
    public_key: &[u8],
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, Error> {
    seal(lzrc_seal_binary_envelope, public_key, plaintext, associated_data)
}

pub fn open_binary_envelope(
    secret_key: &[u8],
    sealed_binary_envelope: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, Error> {
    open(
        lzrc_open_binary_envelope,
        secret_key,
        sealed_binary_envelope,
        associated_data,
    )
}

pub fn base64_encode(data: &[u8]) -> Result<String, Error> {
    let mut output = LzrcBuffer {
        data: ptr::null_mut(),
        len: 0,
    };
    let mut error = LzrcError {
        code: 0,
        message: [0; 256],
    };
    let status = unsafe {
        lzrc_base64_encode(data.as_ptr(), data.len(), &mut output, &mut error)
    };
    if status != 0 {
        return Err(read_error(&error));
    }
    let owned = OwnedBuffer::take(output);
    Ok(String::from_utf8_lossy(&owned.bytes()).into_owned())
}

pub fn base64_decode(text: &str) -> Result<Vec<u8>, Error> {
    let mut output = LzrcBuffer {
        data: ptr::null_mut(),
        len: 0,
    };
    let mut error = LzrcError {
        code: 0,
        message: [0; 256],
    };
    let status = unsafe {
        lzrc_base64_decode(
            text.as_ptr() as *const c_char,
            text.len(),
            &mut output,
            &mut error,
        )
    };
    if status != 0 {
        return Err(read_error(&error));
    }
    Ok(OwnedBuffer::take(output).bytes())
}

pub struct Session {
    handle: *mut LzrcSession,
}

impl Session {
    pub fn initiate(public_key: &[u8]) -> Result<(Self, Vec<u8>), Error> {
        let mut hello = LzrcBuffer {
            data: ptr::null_mut(),
            len: 0,
        };
        let mut handle = ptr::null_mut();
        let mut error = LzrcError {
            code: 0,
            message: [0; 256],
        };
        let status = unsafe {
            lzrc_session_initiate(public_key.as_ptr(), &mut hello, &mut handle, &mut error)
        };
        if status != 0 {
            return Err(read_error(&error));
        }
        Ok((Self { handle }, OwnedBuffer::take(hello).bytes()))
    }

    pub fn accept(secret_key: &[u8], hello: &[u8]) -> Result<(Self, Vec<u8>), Error> {
        let mut reply = LzrcBuffer {
            data: ptr::null_mut(),
            len: 0,
        };
        let mut handle = ptr::null_mut();
        let mut error = LzrcError {
            code: 0,
            message: [0; 256],
        };
        let status = unsafe {
            lzrc_session_accept(
                secret_key.as_ptr(),
                hello.as_ptr(),
                hello.len(),
                &mut reply,
                &mut handle,
                &mut error,
            )
        };
        if status != 0 {
            return Err(read_error(&error));
        }
        Ok((Self { handle }, OwnedBuffer::take(reply).bytes()))
    }

    pub fn finish(&mut self, reply: &[u8]) -> Result<(), Error> {
        let mut error = LzrcError {
            code: 0,
            message: [0; 256],
        };
        let status = unsafe {
            lzrc_session_finish(self.handle, reply.as_ptr(), reply.len(), &mut error)
        };
        if status != 0 {
            return Err(read_error(&error));
        }
        Ok(())
    }

    pub fn send(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let mut record = LzrcBuffer {
            data: ptr::null_mut(),
            len: 0,
        };
        let mut error = LzrcError {
            code: 0,
            message: [0; 256],
        };
        let status = unsafe {
            lzrc_session_send(
                self.handle,
                plaintext.as_ptr(),
                plaintext.len(),
                &mut record,
                &mut error,
            )
        };
        if status != 0 {
            return Err(read_error(&error));
        }
        Ok(OwnedBuffer::take(record).bytes())
    }

    pub fn receive(&mut self, record: &[u8]) -> Result<Vec<u8>, Error> {
        let mut plaintext = LzrcBuffer {
            data: ptr::null_mut(),
            len: 0,
        };
        let mut error = LzrcError {
            code: 0,
            message: [0; 256],
        };
        let status = unsafe {
            lzrc_session_receive(
                self.handle,
                record.as_ptr(),
                record.len(),
                &mut plaintext,
                &mut error,
            )
        };
        if status != 0 {
            return Err(read_error(&error));
        }
        Ok(OwnedBuffer::take(plaintext).bytes())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { lzrc_session_free(self.handle) }
        }
    }
}
