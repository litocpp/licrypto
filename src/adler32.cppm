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
    auto first = first_;
    auto second = second_;
    const auto add_bytes = [&](slice<u8> bytes) {
      for (const auto byte : bytes) {
        first += byte.to_primitive();
        second += first;
      }
    };
    while (input.len() >= usize(32)) {
      const auto size = rstd::min(block_size, input.len());
      using Bytes = rstd::simd::Simd<u8, 8>;
      using Sums = rstd::simd::Simd<u32, 8>;
      const auto weights = Sums::from_array(
          {u32(8), u32(7), u32(6), u32(5), u32(4), u32(3), u32(2), u32(1)});
      const auto end = size.to_primitive() & ~rstd::size_t(7);
      Sums sum, prior;
      [[unsafe]] {
        const auto *bytes = input.as_raw_ptr();
        for (rstd::size_t i = 0; i < end; i += 8) {
          prior = prior + sum;
          sum = sum + Bytes::load_unaligned(bytes + i).cast<u32>();
        }
      }
      // Each byte contributes to its own group by position and to each later
      // group eight times.
      second += static_cast<unsigned>(end) * first +
                8u * prior.reduce_sum().to_primitive() +
                (sum * weights).reduce_sum().to_primitive();
      first += sum.reduce_sum().to_primitive();
      add_bytes(input.subslice(usize(end), size - usize(end)));
      first %= 65521u;
      second %= 65521u;
      input = input.subslice(size, input.len() - size);
    }
    if (!input.is_empty()) {
      add_bytes(input);
      first %= 65521u;
      second %= 65521u;
    }
    first_ = first;
    second_ = second;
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
