export module licrypto:adler32;
import rstd;

using namespace rstd::prelude;

export namespace licrypto {

class Adler32 {
  unsigned first_ = 1;
  unsigned second_ = 0;

public:
  static constexpr auto make() noexcept -> Adler32 { return {}; }
  void update(slice<u8> input) noexcept {
    constexpr usize block_size(5552);
    while (!input.is_empty()) {
      const auto size = rstd::min(block_size, input.len());
      for (const auto byte : input.subslice(usize(), size)) {
        first_ += byte.to_primitive();
        second_ += first_;
      }
      first_ %= 65521u;
      second_ %= 65521u;
      input = input.subslice(size, input.len() - size);
    }
  }
  constexpr auto value() const noexcept -> u32 {
    return u32((second_ << 16) | first_);
  }
  constexpr void reset() noexcept {
    first_ = 1;
    second_ = 0;
  }
};

inline auto adler32(slice<u8> input) noexcept -> u32 {
  auto state = Adler32::make();
  state.update(input);
  return state.value();
}

} // namespace licrypto
