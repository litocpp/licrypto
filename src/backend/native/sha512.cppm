module licrypto:backend.native.sha512;
import rstd;
using namespace rstd::prelude;
namespace licrypto::backend {
constexpr auto rotate_right(uint64_t value, uint64_t count) noexcept
    -> uint64_t {
  return (value >> count) | (value << (64u - count));
}

constexpr array<uint64_t, 80> SHA512_CONSTANTS = {
    0x428a2f98d728ae22ull, 0x7137449123ef65cdull, 0xb5c0fbcfec4d3b2full,
    0xe9b5dba58189dbbcull, 0x3956c25bf348b538ull, 0x59f111f1b605d019ull,
    0x923f82a4af194f9bull, 0xab1c5ed5da6d8118ull, 0xd807aa98a3030242ull,
    0x12835b0145706fbeull, 0x243185be4ee4b28cull, 0x550c7dc3d5ffb4e2ull,
    0x72be5d74f27b896full, 0x80deb1fe3b1696b1ull, 0x9bdc06a725c71235ull,
    0xc19bf174cf692694ull, 0xe49b69c19ef14ad2ull, 0xefbe4786384f25e3ull,
    0x0fc19dc68b8cd5b5ull, 0x240ca1cc77ac9c65ull, 0x2de92c6f592b0275ull,
    0x4a7484aa6ea6e483ull, 0x5cb0a9dcbd41fbd4ull, 0x76f988da831153b5ull,
    0x983e5152ee66dfabull, 0xa831c66d2db43210ull, 0xb00327c898fb213full,
    0xbf597fc7beef0ee4ull, 0xc6e00bf33da88fc2ull, 0xd5a79147930aa725ull,
    0x06ca6351e003826full, 0x142929670a0e6e70ull, 0x27b70a8546d22ffCull,
    0x2e1b21385c26c926ull, 0x4d2c6dfc5ac42aedull, 0x53380d139d95b3dfull,
    0x650a73548baf63deull, 0x766a0abb3c77b2a8ull, 0x81c2c92e47edaee6ull,
    0x92722c851482353bull, 0xa2bfe8a14cf10364ull, 0xa81a664bbc423001ull,
    0xc24b8b70d0f89791ull, 0xc76c51a30654be30ull, 0xd192e819d6ef5218ull,
    0xd69906245565a910ull, 0xf40e35855771202aull, 0x106aa07032bbd1b8ull,
    0x19a4c116b8d2d0c8ull, 0x1e376c085141ab53ull, 0x2748774cdf8eeb99ull,
    0x34b0bcb5e19b48a8ull, 0x391c0cb3c5c95a63ull, 0x4ed8aa4ae3418acbull,
    0x5b9cca4f7763e373ull, 0x682e6ff3d6b2b8a3ull, 0x748f82ee5defb2fcull,
    0x78a5636f43172f60ull, 0x84c87814a1f0ab72ull, 0x8cc702081a6439ecull,
    0x90befffa23631e28ull, 0xa4506cebde82bde9ull, 0xbef9a3f7b2c67915ull,
    0xc67178f2e372532bull, 0xca273eceea26619cull, 0xd186b8c721c0c207ull,
    0xeada7dd6cde0eb1eull, 0xf57d4f7fee6ed178ull, 0x06f067aa72176fbaull,
    0x0a637dc5a2c898a6ull, 0x113f9804bef90daeull, 0x1b710b35131c471bull,
    0x28db77f523047d84ull, 0x32caab7b40c72493ull, 0x3c9ebe0a15c9bebcull,
    0x431d67c49c100d4cull, 0x4cc5d4becb3e42b6ull, 0x597f299cfc657e2aull,
    0x5fcb6fab3ad6faecull, 0x6c44198c4a475817ull,
};

class BuiltinSha512 {
  array<uint64_t, 8> state_ = {
      0x6a09e667f3bcc908ull, 0xbb67ae8584caa73bull, 0x3c6ef372fe94f82bull,
      0xa54ff53a5f1d36f1ull, 0x510e527fade682d1ull, 0x9b05688c2b3e6c1full,
      0x1f83d9abfb41bd6bull, 0x5be0cd19137e2179ull,
  };
  array<uint8_t, 128> block_{};
  uint64_t length_high_{};
  uint64_t length_low_{};
  uint32_t block_length_{};

  void transform() noexcept {
    array<uint64_t, 80> words{};
    for (uint32_t index{}; index < 16u; ++index) {
      const auto position = index * 8u;
      words[usize(index)] =
          (static_cast<uint64_t>(block_[usize(position)]) << 56u) |
          (static_cast<uint64_t>(block_[usize(position + 1u)]) << 48u) |
          (static_cast<uint64_t>(block_[usize(position + 2u)]) << 40u) |
          (static_cast<uint64_t>(block_[usize(position + 3u)]) << 32u) |
          (static_cast<uint64_t>(block_[usize(position + 4u)]) << 24u) |
          (static_cast<uint64_t>(block_[usize(position + 5u)]) << 16u) |
          (static_cast<uint64_t>(block_[usize(position + 6u)]) << 8u) |
          static_cast<uint64_t>(block_[usize(position + 7u)]);
    }
    for (uint32_t index = 16u; index < 80u; ++index) {
      const auto previous = words[usize(index - 15u)];
      const auto near = words[usize(index - 2u)];
      const auto first = rotate_right(previous, 1u) ^
                         rotate_right(previous, 8u) ^ (previous >> 7u);
      const auto second =
          rotate_right(near, 19u) ^ rotate_right(near, 61u) ^ (near >> 6u);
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
    for (uint32_t index{}; index < 80u; ++index) {
      const auto sigma_one =
          rotate_right(e, 14u) ^ rotate_right(e, 18u) ^ rotate_right(e, 41u);
      const auto choice = (e & f) ^ ((~e) & g);
      const auto first = h + sigma_one + choice +
                         SHA512_CONSTANTS[usize(index)] + words[usize(index)];
      const auto sigma_zero =
          rotate_right(a, 28u) ^ rotate_right(a, 34u) ^ rotate_right(a, 39u);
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
  static auto make() noexcept -> BuiltinSha512 { return {}; }

  void update(slice<u8> input) noexcept {
    const auto length = static_cast<uint64_t>(input.len().to_primitive());
    length_low_ += length;
    if (length_low_ < length)
      ++length_high_;
    for (uint64_t index{}; index < length; ++index) {
      block_[usize(block_length_++)] = input[usize(index)].to_primitive();
      if (block_length_ != 128u)
        continue;
      transform();
      block_length_ = 0u;
    }
  }

  auto finalize() && noexcept -> array<u8, 64> {
    const auto bit_length_high = (length_high_ << 3u) | (length_low_ >> 61u);
    const auto bit_length_low = length_low_ << 3u;
    block_[usize(block_length_++)] = 0x80u;
    if (block_length_ > 112u) {
      while (block_length_ < 128u)
        block_[usize(block_length_++)] = 0u;
      transform();
      block_length_ = 0u;
    }
    while (block_length_ < 112u)
      block_[usize(block_length_++)] = 0u;
    for (uint32_t index{}; index < 8u; ++index) {
      const auto shift = 56u - index * 8u;
      block_[usize(112u + index)] =
          static_cast<uint8_t>((bit_length_high >> shift) & 0xffu);
      block_[usize(120u + index)] =
          static_cast<uint8_t>((bit_length_low >> shift) & 0xffu);
    }
    transform();

    auto result = array<u8, 64>{};
    for (uint32_t index{}; index < 8u; ++index) {
      for (uint32_t byte_index{}; byte_index < 8u; ++byte_index) {
        const auto shift = 56u - byte_index * 8u;
        result[usize(index * 8u + byte_index)] =
            u8((state_[usize(index)] >> shift) & 0xffu);
      }
    }
    return result;
  }
};
} // namespace licrypto::backend
