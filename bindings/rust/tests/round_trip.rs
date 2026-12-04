use lzrc_mlkem as lzrc;

#[test]
fn envelope_round_trip() {
    let (public_key, secret_key) = lzrc::generate_keypair().unwrap();
    let message = b"protected build artifact";
    let context = b"release-2026";
    let envelope = lzrc::seal_envelope(&public_key, message, context).unwrap();
    let opened = lzrc::open_envelope(&secret_key, &envelope, context).unwrap();
    assert_eq!(opened, message);
    assert!(lzrc::open_envelope(&secret_key, &envelope, b"other").is_err());
}

#[test]
fn binary_envelope_and_base64_round_trip() {
    let (public_key, secret_key) = lzrc::generate_keypair().unwrap();
    let message = vec![0x5a; 70000];
    let sealed = lzrc::seal_binary_envelope(&public_key, &message, b").text").unwrap();
    let opened = lzrc::open_binary_envelope(&secret_key, &sealed, b").text").unwrap();
    assert_eq!(opened, message);
    let encoded = lzrc::base64_encode(&sealed).unwrap();
    let decoded = lzrc::base64_decode(&encoded).unwrap();
    assert_eq!(decoded, sealed);
}

#[test]
fn session_round_trip() {
    let (public_key, secret_key) = lzrc::generate_keypair().unwrap();
    let (mut initiator, hello) = lzrc::Session::initiate(&public_key).unwrap();
    let (mut responder, reply) = lzrc::Session::accept(&secret_key, &hello).unwrap();
    initiator.finish(&reply).unwrap();
    let record = initiator.send(b"command").unwrap();
    assert_eq!(responder.receive(&record).unwrap(), b"command");
    let record = responder.send(b"response").unwrap();
    assert_eq!(initiator.receive(&record).unwrap(), b"response");
    assert!(responder.receive(&record).is_err());
}

#[test]
fn version_is_available() {
    assert!(!lzrc::version().is_empty());
}
