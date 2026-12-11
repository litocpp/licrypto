export module licrypto:crc32;
import rstd;

using namespace rstd::prelude;

namespace licrypto {
constexpr auto crc32_ieee_table = [] {
  array<unsigned, 256> table{};
  for (unsigned index = 0; index < 256; ++index) {
    auto value = index;
    for (unsigned bit = 0; bit < 8; ++bit)
      value = (value >> 1) ^ (0xedb88320u & (0u - (value & 1u)));
    table[usize(index)] = value;
  }
  return table;
}();
} // namespace licrypto

export namespace licrypto {

class Crc32Ieee {
  unsigned value_ = 0xffffffffu;

public:
  static constexpr auto make() noexcept -> Crc32Ieee { return {}; }
  void update(slice<u8> input) noexcept {
    for (auto byte : input)
      value_ = (value_ >> 8) ^
               crc32_ieee_table[usize((value_ ^ byte.to_primitive()) & 255u)];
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
