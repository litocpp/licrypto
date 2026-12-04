module licrypto:backend.native.sha1;
import rstd;
using namespace rstd::prelude;
namespace licrypto::backend {
class BuiltinSha1 {
  array<rstd::uint32_t, 5> state_ = {0x67452301u, 0xefcdab89u, 0x98badcfeu,
                                     0x10325476u, 0xc3d2e1f0u};
  array<rstd::uint8_t, 64> block_{};
  rstd::uint64_t length_{};
  rstd::uint32_t block_length_{};

  static constexpr auto rotate_left(rstd::uint32_t value,
                                    rstd::uint32_t count) noexcept
      -> rstd::uint32_t {
    return (value << count) | (value >> (32u - count));
  }

  void transform() noexcept {
    array<rstd::uint32_t, 80> words{};
    for (rstd::uint32_t index{}; index < 16u; ++index) {
      const auto position = index * 4u;
      words[usize(index)] =
          (static_cast<rstd::uint32_t>(block_[usize(position)]) << 24u) |
          (static_cast<rstd::uint32_t>(block_[usize(position + 1u)]) << 16u) |
          (static_cast<rstd::uint32_t>(block_[usize(position + 2u)]) << 8u) |
          static_cast<rstd::uint32_t>(block_[usize(position + 3u)]);
    }
    for (rstd::uint32_t index = 16u; index < 80u; ++index)
      words[usize(index)] =
          rotate_left(words[usize(index - 3u)] ^ words[usize(index - 8u)] ^
                          words[usize(index - 14u)] ^ words[usize(index - 16u)],
                      1u);

    auto a = state_[usize(0)];
    auto b = state_[usize(1)];
    auto c = state_[usize(2)];
    auto d = state_[usize(3)];
    auto e = state_[usize(4)];
    for (rstd::uint32_t index{}; index < 80u; ++index) {
      rstd::uint32_t function;
      rstd::uint32_t constant;
      if (index < 20u) {
        function = (b & c) | (~b & d);
        constant = 0x5a827999u;
      } else if (index < 40u) {
        function = b ^ c ^ d;
        constant = 0x6ed9eba1u;
      } else if (index < 60u) {
        function = (b & c) | (b & d) | (c & d);
        constant = 0x8f1bbcdcu;
      } else {
        function = b ^ c ^ d;
        constant = 0xca62c1d6u;
      }
      const auto next =
          rotate_left(a, 5u) + function + e + constant + words[usize(index)];
      e = d;
      d = c;
      c = rotate_left(b, 30u);
      b = a;
      a = next;
    }
    state_[usize(0)] += a;
    state_[usize(1)] += b;
    state_[usize(2)] += c;
    state_[usize(3)] += d;
    state_[usize(4)] += e;
  }

public:
  static auto make() noexcept -> BuiltinSha1 { return {}; }

  void update(slice<u8> input) noexcept {
    length_ += static_cast<rstd::uint64_t>(input.len().to_primitive());
    for (const auto value : input) {
      block_[usize(block_length_++)] = value.to_primitive();
      if (block_length_ == 64u) {
        transform();
        block_length_ = 0u;
      }
    }
  }

  auto finalize() && noexcept -> array<u8, 20> {
    const auto bit_length = length_ * 8u;
    block_[usize(block_length_++)] = 0x80u;
    if (block_length_ > 56u) {
      while (block_length_ < 64u)
        block_[usize(block_length_++)] = 0u;
      transform();
      block_length_ = 0u;
    }
    while (block_length_ < 56u)
      block_[usize(block_length_++)] = 0u;
    for (rstd::uint32_t index{}; index < 8u; ++index)
      block_[usize(56u + index)] =
          static_cast<rstd::uint8_t>(bit_length >> (56u - index * 8u));
    transform();

    auto result = array<u8, 20>{};
    for (rstd::uint32_t index{}; index < 5u; ++index)
      for (rstd::uint32_t byte_index{}; byte_index < 4u; ++byte_index)
        result[usize(index * 4u + byte_index)] =
            u8((state_[usize(index)] >> (24u - byte_index * 8u)) & 0xffu);
    return result;
  }
};
} // namespace licrypto::backend
