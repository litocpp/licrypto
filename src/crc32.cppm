export module licrypto:crc32;
import rstd;

using namespace rstd::prelude;

namespace licrypto {
constexpr auto crc32_ieee_tables = [] {
  array<array<unsigned, 256>, 8> tables{};
  for (unsigned index = 0; index < 256; ++index) {
    auto value = index;
    for (unsigned bit = 0; bit < 8; ++bit)
      value = (value >> 1) ^ (0xedb88320u & (0u - (value & 1u)));
    tables[usize()][usize(index)] = value;
  }
  for (usize position(1); position < usize(8); ++position) {
    for (usize index; index < usize(256); ++index) {
      const auto value = tables[position - usize(1)][index];
      tables[position][index] =
          (value >> 8) ^ tables[usize()][usize(value & 255u)];
    }
  }
  return tables;
}();
} // namespace licrypto

export namespace licrypto {

class Crc32Ieee {
  unsigned value_ = 0xffffffffu;

public:
  static constexpr auto make() noexcept -> Crc32Ieee { return {}; }
  void update(slice<u8> input) noexcept {
    auto value = value_;
    const auto input_size = input.len().to_primitive();
    const auto bulk_size = input_size & ~rstd::size_t(7);
    [[unsafe]] {
      const auto *bytes =
          reinterpret_cast<const unsigned char *>(input.as_raw_ptr());
      for (rstd::size_t offset = 0; offset < bulk_size; offset += 8) {
        rstd::uint64_t word;
        __builtin_memcpy(&word, bytes + offset, sizeof(word));
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
        word = __builtin_bswap64(word);
#endif
        word ^= value;
        value = crc32_ieee_tables[usize(7)][usize(word & 255u)] ^
                crc32_ieee_tables[usize(6)][usize((word >> 8) & 255u)] ^
                crc32_ieee_tables[usize(5)][usize((word >> 16) & 255u)] ^
                crc32_ieee_tables[usize(4)][usize((word >> 24) & 255u)] ^
                crc32_ieee_tables[usize(3)][usize((word >> 32) & 255u)] ^
                crc32_ieee_tables[usize(2)][usize((word >> 40) & 255u)] ^
                crc32_ieee_tables[usize(1)][usize((word >> 48) & 255u)] ^
                crc32_ieee_tables[usize(0)][usize(word >> 56)];
      }
      for (auto offset = bulk_size; offset < input_size; ++offset)
        value =
            (value >> 8) ^
            crc32_ieee_tables[usize()][usize((value ^ bytes[offset]) & 255u)];
    }
    value_ = value;
  }
  constexpr auto value() const noexcept -> u32 {
    return u32(value_ ^ 0xffffffffu);
  }
  constexpr void reset() noexcept { value_ = 0xffffffffu; }
};

inline auto crc32_ieee(slice<u8> input) noexcept -> u32 {
  auto state = Crc32Ieee::make();
  state.update(input);
  return state.value();
}

} // namespace licrypto
