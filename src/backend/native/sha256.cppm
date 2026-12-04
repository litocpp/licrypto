module licrypto:backend.native.sha256;
import rstd;
using namespace rstd::prelude;
namespace licrypto::backend {
constexpr auto rotate_right(uint32_t value, uint32_t count) noexcept
    -> uint32_t {
  return (value >> count) | (value << (32u - count));
}

constexpr array<uint32_t, 64> SHA256_CONSTANTS = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu,
    0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u,
    0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u,
    0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u,
    0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
    0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u,
    0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u, 0x1e376c08u,
    0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu,
    0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

class BuiltinSha256 {
  array<uint32_t, 8> state_ = {
      0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
      0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
  };
  array<uint8_t, 64> block_{};
  uint64_t length_{};
  uint32_t block_length_{};

  void transform() noexcept {
    array<uint32_t, 64> words{};
    for (uint32_t index{}; index < 16u; ++index) {
      const auto position = index * 4u;
      words[usize(index)] =
          (static_cast<uint32_t>(block_[usize(position)]) << 24u) |
          (static_cast<uint32_t>(block_[usize(position + 1u)]) << 16u) |
          (static_cast<uint32_t>(block_[usize(position + 2u)]) << 8u) |
          static_cast<uint32_t>(block_[usize(position + 3u)]);
    }
    for (uint32_t index = 16u; index < 64u; ++index) {
      const auto previous = words[usize(index - 15u)];
      const auto near = words[usize(index - 2u)];
      const auto first = rotate_right(previous, 7u) ^
                         rotate_right(previous, 18u) ^ (previous >> 3u);
      const auto second =
          rotate_right(near, 17u) ^ rotate_right(near, 19u) ^ (near >> 10u);
      words[usize(index)] =
          words[usize(index - 16u)] + first + words[usize(index - 7u)] + second;
    }

    auto a = state_[usize(0)];
    auto b = state_[usize(1)];
    auto c = state_[usize(2)];
    auto d = state_[usize(3)];
    auto e = state_[usize(4)];
    auto f = state_[usize(5)];
    auto g = state_[usize(6)];
    auto h = state_[usize(7)];
    for (uint32_t index{}; index < 64u; ++index) {
      const auto sigma_one =
          rotate_right(e, 6u) ^ rotate_right(e, 11u) ^ rotate_right(e, 25u);
      const auto choice = (e & f) ^ ((~e) & g);
      const auto first = h + sigma_one + choice +
                         SHA256_CONSTANTS[usize(index)] + words[usize(index)];
      const auto sigma_zero =
          rotate_right(a, 2u) ^ rotate_right(a, 13u) ^ rotate_right(a, 22u);
      const auto majority = (a & b) ^ (a & c) ^ (b & c);
      const auto second = sigma_zero + majority;
      h = g;
      g = f;
      f = e;
      e = d + first;
      d = c;
      c = b;
      b = a;
      a = first + second;
    }
    state_[usize(0)] += a;
    state_[usize(1)] += b;
    state_[usize(2)] += c;
    state_[usize(3)] += d;
    state_[usize(4)] += e;
    state_[usize(5)] += f;
    state_[usize(6)] += g;
    state_[usize(7)] += h;
  }

public:
  static auto make() noexcept -> BuiltinSha256 { return {}; }

  void update(slice<u8> input) noexcept {
    const auto length = static_cast<uint64_t>(input.len().to_primitive());
    length_ += length;
    for (uint64_t index{}; index < length; ++index) {
      block_[usize(block_length_++)] = input[usize(index)].to_primitive();
      if (block_length_ != 64u)
        continue;
      transform();
      block_length_ = 0u;
    }
  }

  auto finalize() && noexcept -> array<u8, 32> {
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
    for (uint32_t index{}; index < 8u; ++index) {
      const auto shift = 56u - index * 8u;
      block_[usize(56u + index)] =
          static_cast<uint8_t>((bit_length >> shift) & 0xffu);
    }
    transform();

    auto result = array<u8, 32>{};
    for (uint32_t index{}; index < 8u; ++index) {
      for (uint32_t byte_index{}; byte_index < 4u; ++byte_index) {
        const auto shift = 24u - byte_index * 8u;
        result[usize(index * 4u + byte_index)] =
            u8((state_[usize(index)] >> shift) & 0xffu);
      }
    }
    return result;
  }
};
} // namespace licrypto::backend
