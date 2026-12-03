#include <cstring>
#include <span>
#include <string>
#include <vector>

#include "lzrc/license.hpp"
#include "lzrc/lzrc.h"
#include "lzrc/mlkem1024.hpp"
#include "lzrc/vault.hpp"
#include "test.h"

using namespace lzrc;
using namespace std;

namespace {

SecureVector make_bytes(size_t size, uint8_t seed) {
    SecureVector out(size);
    for (size_t i = 0; i < size; ++i) {
        out.data()[i] = static_cast<byte>((i * 29 + seed) & 0xFF);
    }
    return out;
}

void test_license_lifecycle() {
    auto kp = mlkem1024_generate();
    CHECK(kp.has_value());

    License lic;
    lic.product_id = "acme-vision-sdk";
    lic.customer_id = "cust_90421";
    lic.device_id = "tpm-ek-sha256:8f41c09b22";
    lic.issued_at = 1700000000ULL;
    lic.not_before = 1700000100ULL;
    lic.expires_at = 1800000000ULL;
    lic.features = 0x05ULL; // bits 0 and 2
    lic.metadata = R"({"tier":"enterprise","seats":50})";

    auto token = issue_license(kp->public_key, lic);
    CHECK(token.has_value());

    // Valid check inside time window, matching device & features
    auto ok = verify_license(kp->secret_key.as_span(),
                             token->as_span(),
                             "acme-vision-sdk",
                             "tpm-ek-sha256:8f41c09b22",
                             1750000000ULL,
                             0x05ULL);
    CHECK(ok.has_value());
    CHECK(ok->customer_id == "cust_90421");
    CHECK(ok->metadata == lic.metadata);
    CHECK(ok->has_feature(0x01ULL));
    CHECK(!ok->has_feature(0x02ULL));

    // Wrong device rejected
    CHECK(!verify_license(kp->secret_key.as_span(),
                          token->as_span(),
                          "acme-vision-sdk",
                          "tpm-ek-sha256:other-host",
                          1750000000ULL,
                          0x05ULL)
               .has_value());

    // Wrong product rejected
    CHECK(!verify_license(kp->secret_key.as_span(),
                          token->as_span(),
                          "other-product",
                          "tpm-ek-sha256:8f41c09b22",
                          1750000000ULL,
                          0x05ULL)
               .has_value());

    // Not yet valid rejected
    CHECK(!verify_license(kp->secret_key.as_span(),
                          token->as_span(),
                          "acme-vision-sdk",
                          "tpm-ek-sha256:8f41c09b22",
                          1700000050ULL,
                          0x05ULL)
               .has_value());

    // Expired rejected
    CHECK(!verify_license(kp->secret_key.as_span(),
                          token->as_span(),
                          "acme-vision-sdk",
                          "tpm-ek-sha256:8f41c09b22",
                          1800000001ULL,
                          0x05ULL)
               .has_value());

    // Missing feature bit rejected
    CHECK(!verify_license(kp->secret_key.as_span(),
                          token->as_span(),
                          "acme-vision-sdk",
                          "tpm-ek-sha256:8f41c09b22",
                          1750000000ULL,
                          0x07ULL)
               .has_value());

    // Tampered token rejected
    SecureVector tampered(*token);
    tampered.data()[tampered.size() - 1] ^= byte{0x01};
    CHECK(!verify_license(kp->secret_key.as_span(),
                          tampered.as_span(),
                          "acme-vision-sdk",
                          "tpm-ek-sha256:8f41c09b22",
                          1750000000ULL,
                          0x05ULL)
               .has_value());
}

void test_vault_and_licensed_loading() {
    auto kp = mlkem1024_generate();
    CHECK(kp.has_value());

    SecureVector weights = make_bytes(96 * 1024, 0x33);
    SecureVector config = make_bytes(512, 0x77);

    vector<VaultEntry> entries;
    entries.push_back(VaultEntry{"weights/model.onnx", weights});
    entries.push_back(VaultEntry{"config/runtime.json", config});

    auto sealed = seal_vault(kp->public_key, entries, "release-2026", 32 * 1024);
    CHECK(sealed.has_value());

    auto listing = list_vault(kp->secret_key.as_span(), sealed->as_span(), "release-2026");
    CHECK(listing.has_value());
    CHECK(listing->size() == 2);
    CHECK((*listing)[0].name == "weights/model.onnx");
    CHECK((*listing)[0].size == weights.size());
    CHECK((*listing)[1].name == "config/runtime.json");

    // Unseal directly into zeroizing RAM
    auto loaded_weights = open_vault_entry(
        kp->secret_key.as_span(), sealed->as_span(), "weights/model.onnx", "release-2026");
    CHECK(loaded_weights.has_value());
    CHECK(loaded_weights->size() == weights.size());
    CHECK(memcmp(loaded_weights->data(), weights.data(), weights.size()) == 0);

    // Wrong label fails authentication
    CHECK(!open_vault_entry(kp->secret_key.as_span(),
                            sealed->as_span(),
                            "weights/model.onnx",
                            "wrong-label")
               .has_value());

    // Missing entry fails cleanly
    CHECK(!open_vault_entry(kp->secret_key.as_span(),
                            sealed->as_span(),
                            "weights/missing.onnx",
                            "release-2026")
               .has_value());

    // License-gated asset loading
    License lic;
    lic.product_id = "model-runtime";
    lic.customer_id = "enterprise-01";
    lic.device_id = "hw-id-01";
    lic.not_before = 1700000000ULL;
    lic.expires_at = 1900000000ULL;
    lic.features = 0x10ULL;
    auto token = issue_license(kp->public_key, lic);
    CHECK(token.has_value());

    auto gated_ok = open_licensed_vault_entry(kp->secret_key.as_span(),
                                              sealed->as_span(),
                                              "config/runtime.json",
                                              token->as_span(),
                                              "model-runtime",
                                              "hw-id-01",
                                              1750000000ULL,
                                              0x10ULL,
                                              "release-2026");
    CHECK(gated_ok.has_value());
    CHECK(gated_ok->size() == config.size());
    CHECK(memcmp(gated_ok->data(), config.data(), config.size()) == 0);

    // Expired license blocks vault opening
    CHECK(!open_licensed_vault_entry(kp->secret_key.as_span(),
                                     sealed->as_span(),
                                     "config/runtime.json",
                                     token->as_span(),
                                     "model-runtime",
                                     "hw-id-01",
                                     1900000001ULL,
                                     0x10ULL,
                                     "release-2026")
               .has_value());

    // C ABI round trip for license + licensed vault entry
    lzrc_buffer c_token{};
    lzrc_error err{};
    CHECK(lzrc_license_issue(reinterpret_cast<const uint8_t*>(kp->public_key.data()),
                             "model-runtime",
                             "enterprise-01",
                             "hw-id-01",
                             1700000000ULL,
                             1700000000ULL,
                             1900000000ULL,
                             0x10ULL,
                             "{}",
                             &c_token,
                             &err) == 0);

    uint64_t out_features = 0;
    uint64_t out_expires = 0;
    lzrc_buffer out_customer{};
    CHECK(lzrc_license_verify(reinterpret_cast<const uint8_t*>(kp->secret_key.data()),
                              c_token.data,
                              c_token.len,
                              "model-runtime",
                              "hw-id-01",
                              1750000000ULL,
                              0x10ULL,
                              &out_features,
                              &out_expires,
                              &out_customer,
                              &err) == 0);
    CHECK(out_features == 0x10ULL);
    CHECK(out_expires == 1900000000ULL);
    CHECK(out_customer.len == strlen("enterprise-01"));
    lzrc_buffer_free(out_customer);

    lzrc_buffer c_asset{};
    CHECK(lzrc_vault_open_licensed_entry(reinterpret_cast<const uint8_t*>(kp->secret_key.data()),
                                         reinterpret_cast<const uint8_t*>(sealed->data()),
                                         sealed->size(),
                                         "config/runtime.json",
                                         c_token.data,
                                         c_token.len,
                                         "model-runtime",
                                         "hw-id-01",
                                         1750000000ULL,
                                         0x10ULL,
                                         "release-2026",
                                         &c_asset,
                                         &err) == 0);
    CHECK(c_asset.len == config.size());
    CHECK(memcmp(c_asset.data, config.data(), config.size()) == 0);
    lzrc_buffer_free(c_asset);
    lzrc_buffer_free(c_token);
}

} // namespace

int main() {
    test_license_lifecycle();
    test_vault_and_licensed_loading();
    return lzrc::test::summary("test_license_vault");
}
