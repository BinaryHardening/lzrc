#include "lzrc/binary_envelope.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>
#include <limits>
#include <string>

#include "format.hpp"
#include "lzrc/crypto.hpp"
#include "lzrc/mlkem1024.hpp"

namespace lzrc {

using namespace std;

namespace {

constexpr string_view binary_envelope_magic = "LZRCPBE1";
constexpr string_view binary_envelope_kdf_info = "LZRC-MLKEM/v1/binary-envelope";
constexpr uint8_t binary_envelope_version = 1;
constexpr uint8_t binary_envelope_suite = 1;
constexpr uint8_t chunk_flag_final = 1;

constexpr size_t header_chunk_size_offset = 12;
constexpr size_t header_nonce_offset = 16;
constexpr size_t header_length_offset = 24;
constexpr size_t header_kem_length_offset = 32;
constexpr size_t chunk_index_offset = 0;
constexpr size_t chunk_flags_offset = 4;
constexpr size_t chunk_length_offset = 8;

struct ParsedHeader {
    uint32_t chunk_size{0};
    SecureArray<8> nonce_prefix{};
    uint64_t plaintext_length{0};
};

struct BinaryEnvelopeContext {
    SecureArray<32> key{};
    SecureArray<8> nonce_prefix{};
    SecureVector header{};
    SecureVector kem_ciphertext{};
    uint32_t chunk_size{0};
    uint64_t plaintext_length{0};
};

SecureVector make_header(uint32_t chunk_size,
                         span<const byte> nonce_prefix,
                         uint64_t plaintext_length) {
    SecureVector header(binary_envelope_header_bytes);
    detail::put_magic(header.data(), binary_envelope_magic);
    header.data()[8] = byte{binary_envelope_version};
    header.data()[9] = byte{binary_envelope_suite};
    header.data()[10] = byte{0};
    header.data()[11] = byte{0};
    detail::put_u32(header.data() + header_chunk_size_offset, chunk_size);
    memcpy(header.data() + header_nonce_offset, nonce_prefix.data(), nonce_prefix.size());
    detail::put_u64(header.data() + header_length_offset, plaintext_length);
    detail::put_u32(header.data() + header_kem_length_offset, static_cast<uint32_t>(mlkem1024_ciphertext_bytes));
    detail::put_u32(header.data() + 36, 0);
    return header;
}

Result<ParsedHeader> parse_header(span<const byte> header) {
    if (header.size() != binary_envelope_header_bytes) {
        return unexpected(Error(ErrorCode::malformed_envelope, "binary envelope header has an unexpected length"));
    }
    if (!detail::has_magic(header, binary_envelope_magic)) {
        return unexpected(Error(ErrorCode::malformed_envelope, "binary envelope magic does not match"));
    }
    if (header[8] != byte{binary_envelope_version}) {
        return unexpected(Error(ErrorCode::unsupported_version, "unsupported binary envelope version"));
    }
    if (header[9] != byte{binary_envelope_suite}) {
        return unexpected(Error(ErrorCode::unsupported_version, "unsupported binary envelope suite"));
    }
    if (header[10] != byte{0} || header[11] != byte{0}) {
        return unexpected(Error(ErrorCode::malformed_envelope, "binary envelope header has unsupported flags"));
    }

    ParsedHeader parsed;
    parsed.chunk_size = detail::get_u32(header.data() + header_chunk_size_offset);
    if (parsed.chunk_size == 0 || parsed.chunk_size > binary_envelope_max_chunk_bytes) {
        return unexpected(Error(ErrorCode::malformed_envelope, "binary envelope chunk size is outside the allowed range"));
    }
    memcpy(parsed.nonce_prefix.data(), header.data() + header_nonce_offset, parsed.nonce_prefix.size());
    parsed.plaintext_length = detail::get_u64(header.data() + header_length_offset);
    const uint32_t kem_length = detail::get_u32(header.data() + header_kem_length_offset);
    if (kem_length != mlkem1024_ciphertext_bytes) {
        return unexpected(Error(ErrorCode::malformed_envelope, "unexpected ML-KEM ciphertext length in binary envelope"));
    }
    if (detail::get_u32(header.data() + 36) != 0) {
        return unexpected(Error(ErrorCode::malformed_envelope, "binary envelope header reserved field is not zero"));
    }
    return parsed;
}

SecureVector derive_key(span<const byte> shared_secret, span<const byte> kem_ciphertext) {
    const Digest256 salt = sha256(kem_ciphertext);
    return hkdf_sha256(shared_secret,
                       span<const byte>(salt.data(), salt.size()),
                       span<const byte>(reinterpret_cast<const byte*>(binary_envelope_kdf_info.data()),
                                        binary_envelope_kdf_info.size()),
                       32);
}

Result<BinaryEnvelopeContext> build_sealer(span<const byte> recipient_public_key,
                                    size_t chunk_size,
                                    uint64_t plaintext_length) {
    if (recipient_public_key.size() != mlkem1024_public_key_bytes) {
        return unexpected(Error(ErrorCode::invalid_key, "recipient public key must be an ML-KEM-1024 key"));
    }
    if (chunk_size == 0 || chunk_size > binary_envelope_max_chunk_bytes) {
        return unexpected(Error(ErrorCode::invalid_argument, "binary envelope chunk size is outside the allowed range"));
    }
    auto encapsulation = mlkem1024_encapsulate(recipient_public_key);
    if (!encapsulation) {
        return unexpected(encapsulation.error());
    }
    auto nonce_prefix = random_bytes(8);
    if (!nonce_prefix) {
        return unexpected(nonce_prefix.error());
    }

    BinaryEnvelopeContext context;
    context.chunk_size = static_cast<uint32_t>(chunk_size);
    context.plaintext_length = plaintext_length;
    memcpy(context.nonce_prefix.data(), nonce_prefix->data(), context.nonce_prefix.size());
    context.header = make_header(context.chunk_size, context.nonce_prefix.as_span(), plaintext_length);
    context.kem_ciphertext.assign(span<const byte>(encapsulation->ciphertext.data(),
                                                    encapsulation->ciphertext.size()));
    SecureVector key = derive_key(encapsulation->shared_secret.as_span(),
                                  span<const byte>(encapsulation->ciphertext.data(),
                                                   encapsulation->ciphertext.size()));
    memcpy(context.key.data(), key.data(), context.key.size());
    return context;
}

Result<BinaryEnvelopeContext> build_opener(span<const byte> recipient_secret_key,
                                    span<const byte> header,
                                    span<const byte> kem_ciphertext) {
    if (recipient_secret_key.size() != mlkem1024_secret_key_bytes) {
        return unexpected(Error(ErrorCode::invalid_key, "recipient secret key must be an ML-KEM-1024 key"));
    }
    auto parsed = parse_header(header);
    if (!parsed) {
        return unexpected(parsed.error());
    }
    if (kem_ciphertext.size() != mlkem1024_ciphertext_bytes) {
        return unexpected(Error(ErrorCode::malformed_envelope, "unexpected ML-KEM ciphertext length in binary envelope"));
    }
    auto shared_secret = mlkem1024_decapsulate(kem_ciphertext, recipient_secret_key);
    if (!shared_secret) {
        return unexpected(shared_secret.error());
    }

    BinaryEnvelopeContext context;
    context.chunk_size = parsed->chunk_size;
    context.plaintext_length = parsed->plaintext_length;
    context.nonce_prefix = parsed->nonce_prefix;
    context.header.assign(header);
    context.kem_ciphertext.assign(kem_ciphertext);
    SecureVector key = derive_key(shared_secret->as_span(), kem_ciphertext);
    memcpy(context.key.data(), key.data(), context.key.size());
    return context;
}

array<byte, 12> make_chunk_nonce(span<const byte> prefix, uint32_t index) {
    array<byte, 12> nonce{};
    memcpy(nonce.data(), prefix.data(), prefix.size());
    nonce[8] = static_cast<byte>((index >> 24) & 0xffU);
    nonce[9] = static_cast<byte>((index >> 16) & 0xffU);
    nonce[10] = static_cast<byte>((index >> 8) & 0xffU);
    nonce[11] = static_cast<byte>(index & 0xffU);
    return nonce;
}

Result<SecureVector> seal_chunk(const BinaryEnvelopeContext& context,
                                uint32_t index,
                                bool final,
                                span<const byte> plaintext,
                                span<const byte> associated_data) {
    if (plaintext.size() > context.chunk_size) {
        return unexpected(Error(ErrorCode::invalid_argument, "binary envelope chunk exceeds the declared chunk size"));
    }
    SecureVector chunk_header(binary_envelope_chunk_header_bytes);
    detail::put_u32(chunk_header.data() + chunk_index_offset, index);
    chunk_header.data()[chunk_flags_offset] = static_cast<byte>(final ? chunk_flag_final : 0);
    chunk_header.data()[5] = byte{0};
    chunk_header.data()[6] = byte{0};
    chunk_header.data()[7] = byte{0};
    detail::put_u32(chunk_header.data() + chunk_length_offset,
                    static_cast<uint32_t>(plaintext.size() + 16));

    const array<byte, 12> nonce = make_chunk_nonce(context.nonce_prefix.as_span(), index);
    SecureVector aad(context.header.size() + chunk_header.size() + associated_data.size());
    memcpy(aad.data(), context.header.data(), context.header.size());
    memcpy(aad.data() + context.header.size(), chunk_header.data(), chunk_header.size());
    if (!associated_data.empty()) {
        memcpy(aad.data() + context.header.size() + chunk_header.size(),
               associated_data.data(),
               associated_data.size());
    }

    auto sealed = aead_seal(context.key.as_span(),
                            span<const byte>(nonce.data(), nonce.size()),
                            aad.as_span(),
                            plaintext);
    if (!sealed) {
        return unexpected(sealed.error());
    }
    SecureVector output(chunk_header.size() + sealed->size());
    memcpy(output.data(), chunk_header.data(), chunk_header.size());
    memcpy(output.data() + chunk_header.size(), sealed->data(), sealed->size());
    return output;
}

Result<SecureVector> open_chunk(const BinaryEnvelopeContext& context,
                                uint32_t expected_index,
                                span<const byte> chunk_header,
                                span<const byte> sealed_data,
                                span<const byte> associated_data,
                                bool& final) {
    if (chunk_header.size() != binary_envelope_chunk_header_bytes) {
        return unexpected(Error(ErrorCode::malformed_envelope, "binary envelope chunk header is truncated"));
    }
    const uint32_t index = detail::get_u32(chunk_header.data() + chunk_index_offset);
    if (index != expected_index) {
        return unexpected(Error(ErrorCode::authentication_failed, "binary envelope chunk is out of order or replayed"));
    }
    const uint8_t flags = static_cast<uint8_t>(chunk_header[chunk_flags_offset]);
    if ((flags & ~chunk_flag_final) != 0 || chunk_header[5] != byte{0} ||
        chunk_header[6] != byte{0} || chunk_header[7] != byte{0}) {
        return unexpected(Error(ErrorCode::malformed_envelope, "binary envelope chunk has unsupported flags"));
    }
    final = (flags & chunk_flag_final) != 0;
    const uint32_t sealed_length = detail::get_u32(chunk_header.data() + chunk_length_offset);
    if (sealed_length < 16 || sealed_length != sealed_data.size()) {
        return unexpected(Error(ErrorCode::malformed_envelope, "binary envelope chunk length does not match its header"));
    }
    if (sealed_length > context.chunk_size + 16) {
        return unexpected(Error(ErrorCode::malformed_envelope, "binary envelope chunk exceeds the declared chunk size"));
    }

    const array<byte, 12> nonce = make_chunk_nonce(context.nonce_prefix.as_span(), index);
    SecureVector aad(context.header.size() + chunk_header.size() + associated_data.size());
    memcpy(aad.data(), context.header.data(), context.header.size());
    memcpy(aad.data() + context.header.size(), chunk_header.data(), chunk_header.size());
    if (!associated_data.empty()) {
        memcpy(aad.data() + context.header.size() + chunk_header.size(),
               associated_data.data(),
               associated_data.size());
    }
    return aead_open(context.key.as_span(),
                     span<const byte>(nonce.data(), nonce.size()),
                     aad.as_span(),
                     sealed_data);
}

bool read_exact(istream& input, span<byte> output) {
    if (output.empty()) {
        return true;
    }
    input.read(reinterpret_cast<char*>(output.data()), static_cast<streamsize>(output.size()));
    return input.gcount() == static_cast<streamsize>(output.size());
}

bool write_all(ostream& output, span<const byte> input) {
    if (input.empty()) {
        return true;
    }
    output.write(reinterpret_cast<const char*>(input.data()), static_cast<streamsize>(input.size()));
    return output.good();
}

} // namespace

Result<SecureVector> seal_binary_envelope(span<const byte> recipient_public_key,
                                  span<const byte> plaintext,
                                  span<const byte> associated_data,
                                  size_t chunk_size) {
    auto context = build_sealer(recipient_public_key, chunk_size, plaintext.size());
    if (!context) {
        return unexpected(context.error());
    }

    SecureVector output;
    output.append(context->header.as_span());
    output.append(context->kem_ciphertext.as_span());

    uint32_t index = 0;
    size_t offset = 0;
    while (offset < plaintext.size() || index == 0) {
        const size_t take = min(chunk_size, plaintext.size() - offset);
        const bool is_final = (offset + take == plaintext.size());
        auto chunk = seal_chunk(*context,
                                index,
                                is_final,
                                plaintext.subspan(offset, take),
                                associated_data);
        if (!chunk) {
            return unexpected(chunk.error());
        }
        output.append(chunk->as_span());
        offset += take;
        if (!is_final && index == numeric_limits<uint32_t>::max()) {
            return unexpected(Error(ErrorCode::invalid_argument, "binary envelope chunk index exhausted"));
        }
        ++index;
    }
    return output;
}

Result<SecureVector> open_binary_envelope(span<const byte> recipient_secret_key,
                                  span<const byte> sealed_binary_envelope,
                                  span<const byte> associated_data) {
    if (sealed_binary_envelope.size() < binary_envelope_header_bytes + mlkem1024_ciphertext_bytes + binary_envelope_chunk_header_bytes + 16) {
        return unexpected(Error(ErrorCode::malformed_envelope, "binary envelope is too short"));
    }
    const span<const byte> header = sealed_binary_envelope.first(binary_envelope_header_bytes);
    const span<const byte> kem_ciphertext = sealed_binary_envelope.subspan(binary_envelope_header_bytes,
                                                                    mlkem1024_ciphertext_bytes);
    auto context = build_opener(recipient_secret_key, header, kem_ciphertext);
    if (!context) {
        return unexpected(context.error());
    }

    size_t offset = binary_envelope_header_bytes + mlkem1024_ciphertext_bytes;
    uint32_t index = 0;
    SecureVector plaintext;
    bool saw_final = false;
    while (offset + binary_envelope_chunk_header_bytes <= sealed_binary_envelope.size()) {
        const span<const byte> chunk_header = sealed_binary_envelope.subspan(offset, binary_envelope_chunk_header_bytes);
        offset += binary_envelope_chunk_header_bytes;
        const uint32_t sealed_length = detail::get_u32(chunk_header.data() + chunk_length_offset);
        if (sealed_length < 16 || sealed_length > sealed_binary_envelope.size() - offset) {
            return unexpected(Error(ErrorCode::malformed_envelope, "binary envelope chunk length is out of bounds"));
        }
        const span<const byte> sealed_data = sealed_binary_envelope.subspan(offset, sealed_length);
        offset += sealed_length;

        bool final = false;
        auto chunk = open_chunk(*context, index, chunk_header, sealed_data, associated_data, final);
        if (!chunk) {
            return unexpected(chunk.error());
        }
        plaintext.append(chunk->as_span());
        ++index;
        if (final) {
            saw_final = true;
            break;
        }
    }
    if (!saw_final || offset != sealed_binary_envelope.size()) {
        return unexpected(Error(ErrorCode::malformed_envelope, "binary envelope is missing its final chunk or has trailing data"));
    }
    if (context->plaintext_length != UINT64_MAX && context->plaintext_length != plaintext.size()) {
        return unexpected(Error(ErrorCode::malformed_envelope, "binary envelope length does not match its header"));
    }
    return plaintext;
}

Result<void> seal_stream(span<const byte> recipient_public_key,
                         istream& input,
                         ostream& output,
                         span<const byte> associated_data,
                         size_t chunk_size,
                         uint64_t plaintext_length) {
    auto context = build_sealer(recipient_public_key, chunk_size, plaintext_length);
    if (!context) {
        return unexpected(context.error());
    }
    if (!write_all(output, context->header.as_span())) {
        return unexpected(Error(ErrorCode::io_error, "failed to write binary envelope header"));
    }
    if (!write_all(output, context->kem_ciphertext.as_span())) {
        return unexpected(Error(ErrorCode::io_error, "failed to write binary envelope KEM ciphertext"));
    }

    SecureVector buffer(chunk_size);
    uint32_t index = 0;
    uint64_t written = 0;
    while (true) {
        input.read(reinterpret_cast<char*>(buffer.data()), static_cast<streamsize>(buffer.size()));
        const streamsize got = input.gcount();
        if (got < 0) {
            return unexpected(Error(ErrorCode::io_error, "failed to read binary envelope plaintext"));
        }
        const bool final = input.eof() || static_cast<size_t>(got) < buffer.size();
        if (!final && got == 0) {
            return unexpected(Error(ErrorCode::io_error, "failed to read binary envelope plaintext"));
        }
        if (got > 0 || final) {
            auto chunk = seal_chunk(*context,
                                    index,
                                    final,
                                    span<const byte>(buffer.data(), static_cast<size_t>(got)),
                                    associated_data);
            if (!chunk) {
                return unexpected(chunk.error());
            }
            if (!write_all(output, chunk->as_span())) {
                return unexpected(Error(ErrorCode::io_error, "failed to write binary envelope chunk"));
            }
            written += static_cast<uint64_t>(got);
            if (!final && index == numeric_limits<uint32_t>::max()) {
                return unexpected(Error(ErrorCode::invalid_argument, "binary envelope chunk index exhausted"));
            }
            ++index;
        }
        if (final) {
            break;
        }
    }
    if (plaintext_length != UINT64_MAX && plaintext_length != written) {
        return unexpected(Error(ErrorCode::invalid_argument, "binary envelope plaintext length did not match the declared length"));
    }
    return {};
}

Result<void> open_stream(span<const byte> recipient_secret_key,
                         istream& input,
                         ostream& output,
                         span<const byte> associated_data) {
    SecureVector header(binary_envelope_header_bytes);
    if (!read_exact(input, header.as_span())) {
        return unexpected(Error(ErrorCode::io_error, "failed to read binary envelope header"));
    }
    auto parsed = parse_header(header.as_span());
    if (!parsed) {
        return unexpected(parsed.error());
    }
    SecureVector kem_ciphertext(mlkem1024_ciphertext_bytes);
    if (!read_exact(input, kem_ciphertext.as_span())) {
        return unexpected(Error(ErrorCode::io_error, "failed to read binary envelope KEM ciphertext"));
    }
    auto context = build_opener(recipient_secret_key, header.as_span(), kem_ciphertext.as_span());
    if (!context) {
        return unexpected(context.error());
    }

    uint32_t index = 0;
    uint64_t written = 0;
    while (true) {
        SecureVector chunk_header(binary_envelope_chunk_header_bytes);
        if (!read_exact(input, chunk_header.as_span())) {
            return unexpected(Error(ErrorCode::io_error, "failed to read binary envelope chunk header"));
        }
        const uint32_t sealed_length = detail::get_u32(chunk_header.data() + chunk_length_offset);
        if (sealed_length < 16 || sealed_length > context->chunk_size + 16) {
            return unexpected(Error(ErrorCode::malformed_envelope, "binary envelope chunk length is out of range"));
        }
        SecureVector sealed_data(sealed_length);
        if (!read_exact(input, sealed_data.as_span())) {
            return unexpected(Error(ErrorCode::io_error, "failed to read binary envelope chunk"));
        }
        bool final = false;
        auto chunk = open_chunk(*context, index, chunk_header.as_span(), sealed_data.as_span(), associated_data, final);
        if (!chunk) {
            return unexpected(chunk.error());
        }
        if (!write_all(output, chunk->as_span())) {
            return unexpected(Error(ErrorCode::io_error, "failed to write binary envelope plaintext"));
        }
        written += chunk->size();
        ++index;
        if (final) {
            break;
        }
    }
    if (context->plaintext_length != UINT64_MAX && context->plaintext_length != written) {
        return unexpected(Error(ErrorCode::malformed_envelope, "binary envelope length does not match its header"));
    }
    return {};
}

Result<void> seal_file(span<const byte> recipient_public_key,
                       const filesystem::path& input_path,
                       const filesystem::path& output_path,
                       span<const byte> associated_data,
                       size_t chunk_size) {
    error_code size_error;
    const uint64_t input_size = filesystem::file_size(input_path, size_error);
    const uint64_t declared_size = size_error ? UINT64_MAX : input_size;

    ifstream input(input_path, ios::binary);
    if (!input) {
        return unexpected(Error(ErrorCode::io_error, "failed to open binary envelope input file"));
    }
    ofstream output(output_path, ios::binary | ios::trunc);
    if (!output) {
        return unexpected(Error(ErrorCode::io_error, "failed to open binary envelope output file"));
    }
    auto status = seal_stream(recipient_public_key, input, output, associated_data, chunk_size, declared_size);
    if (!status) {
        output.close();
        filesystem::remove(output_path);
        return status;
    }
    output.flush();
    if (!output) {
        output.close();
        filesystem::remove(output_path);
        return unexpected(Error(ErrorCode::io_error, "failed to flush binary envelope output file"));
    }
    return {};
}

Result<void> open_file(span<const byte> recipient_secret_key,
                       const filesystem::path& input_path,
                       const filesystem::path& output_path,
                       span<const byte> associated_data) {
    ifstream input(input_path, ios::binary);
    if (!input) {
        return unexpected(Error(ErrorCode::io_error, "failed to open sealed binary envelope file"));
    }
    ofstream output(output_path, ios::binary | ios::trunc);
    if (!output) {
        return unexpected(Error(ErrorCode::io_error, "failed to open binary envelope output file"));
    }
    auto status = open_stream(recipient_secret_key, input, output, associated_data);
    if (!status) {
        output.close();
        filesystem::remove(output_path);
        return status;
    }
    output.flush();
    if (!output) {
        output.close();
        filesystem::remove(output_path);
        return unexpected(Error(ErrorCode::io_error, "failed to flush binary envelope output file"));
    }
    return {};
}

} // namespace lzrc
