module licrypto:backend.openssl.bytes;
import rstd;

using namespace rstd::prelude;

namespace licrypto::backend {
auto input_bytes(slice<u8> bytes [[clang::lifetimebound]]) noexcept -> const
    unsigned char * {
  [[unsafe]] {
    return reinterpret_cast<const unsigned char *>(bytes.as_raw_ptr());
  }
}

auto output_bytes(mut_ref<u8[]> bytes [[clang::lifetimebound]]) noexcept
    -> unsigned char * {
  [[unsafe]] { return reinterpret_cast<unsigned char *>(bytes.as_raw_ptr()); }
}
} // namespace licrypto::backend
