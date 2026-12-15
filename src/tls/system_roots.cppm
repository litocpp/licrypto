module;
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <rstd/macro.hpp>

module licrypto:tls.system_roots;
import :error;
import :backend.openssl.error;
import rstd;

using namespace rstd::prelude;
using namespace rstd::literals;
using rstd::path::PathBuf;

namespace licrypto::tls {
#if RSTD_OS_LINUX
auto is_cert_hash(ref<str> name) -> bool {
  if (name.len() != usize(10) || name[usize(8)] != u8('.') ||
      !rstd::ascii::is_digit(name[usize(9)]))
    return false;
  for (usize i{}; i < usize(8); ++i)
    if (!rstd::ascii::is_hex_digit(name[i]) || rstd::ascii::is_upper(name[i]))
      return false;
  return true;
}

auto has_hashed_certs(ref<str> directory) -> bool {
  auto entries = rstd::fs::read_dir(PathBuf::from(directory).as_path());
  if (entries.is_err())
    return false;
  for (auto entry : *entries) {
    if (entry.is_err())
      continue;
    auto name = entry->file_name().into_string();
    if (name.is_err() || !is_cert_hash(name->as_str()))
      continue;
    auto metadata = rstd::fs::metadata(entry->path().as_path());
    if (metadata.is_ok() && metadata->is_file())
      return true;
  }
  return false;
}

auto load_linux_roots(SSL_CTX *handle) -> CryptoResult<empty> {
  constexpr ref<str> directories[] = {
      "/etc/ssl/certs"_str,
      "/usr/lib/ssl/certs"_str,
      "/usr/share/ssl"_str,
      "/etc/pki/ca-trust/extracted/pem/directory-hash"_str,
      "/usr/local/ssl"_str,
      "/usr/local/ssl/certs"_str,
      "/var/ssl/certs"_str,
      "/etc/openssl/certs"_str,
      "/opt/openssl/certs"_str,
      "/etc/ssl"_str,
      "/etc/security/certificates"_str};
  bool on_demand = false;
  for (auto directory : directories) {
    if (!has_hashed_certs(directory))
      continue;
    auto path =
        rstd::ffi::CString::make(Vec<u8>::from(directory.as_bytes())).unwrap();
    if (SSL_CTX_load_verify_dir(handle, path.as_ptr()) != 1)
      return Err(backend::openssl_failure("SSL_CTX_load_verify_dir"_str));
    on_demand = true;
  }
  if (on_demand)
    return Ok(empty{});

  // Restrict file discovery to known system CA bundles.
  constexpr const char *bundles[] = {
      "/etc/ssl/certs/ca-certificates.crt",
      "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
      "/etc/pki/tls/certs/ca-bundle.crt",
      "/etc/ssl/certs/ca-bundle.crt",
      "/etc/ssl/ca-bundle.pem",
      "/etc/ssl/cert.pem",
      "/usr/local/share/certs/ca-root-nss.crt"};
  for (const auto *file : bundles) {
    if (SSL_CTX_load_verify_file(handle, file) == 1)
      break;
    ERR_clear_error();
  }
  return Ok(empty{});
}
#endif

auto load_system_roots(SSL_CTX *handle) -> CryptoResult<empty> {
  if (SSL_CTX_set_default_verify_paths(handle) != 1)
    return Err(
        backend::openssl_failure("SSL_CTX_set_default_verify_paths"_str));
#if RSTD_OS_LINUX
  if (rstd::env::var_os("SSL_CERT_FILE"_str) ||
      rstd::env::var_os("SSL_CERT_DIR"_str))
    return Ok(empty{});

  // Missing compile-time certificate paths still count as success in OpenSSL.
  auto *certs = X509_STORE_get1_all_certs(SSL_CTX_get_cert_store(handle));
  if (!certs)
    return Err(backend::openssl_failure("X509_STORE_get1_all_certs"_str));
  const bool loaded = sk_X509_num(certs) > 0;
  OSSL_STACK_OF_X509_free(certs);
  if (!loaded)
    return load_linux_roots(handle);
#endif
  return Ok(empty{});
}
} // namespace licrypto::tls
