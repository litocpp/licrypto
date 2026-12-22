export module licrypto:encoding;
import rstd;
using namespace rstd::prelude;
using namespace rstd::literals;

export namespace licrypto {

enum class CodecIssue { None, Length, Character, Padding, TrailingBits };

// Positions count input code units. Only complete groups contribute to read and
// written.
struct CodecProgress {
  usize read{};
  usize written{};
  CodecIssue issue{};
  usize index{};
  auto invalid() const -> bool { return issue != CodecIssue::None; }
};

template <class Unit = u8, class A = ::alloc::Global>
auto hex_encode_units(slice<u8> input, A allocator = {})
    -> ::alloc::vec::Vec<Unit, A> {
  constexpr auto digits = "0123456789abcdef"_bytes;
  auto output = ::alloc::vec::Vec<Unit, A>::with_capacity_in(
      input.len() * usize(2), rstd::move(allocator));
  for (auto byte : input) {
    auto value = byte.to_primitive();
    output.push(Unit(digits[usize(value >> 4)].to_primitive()));
    output.push(Unit(digits[usize(value & 15)].to_primitive()));
  }
  return output;
}
} // namespace licrypto

namespace licrypto {
template <class Unit, class Write>
auto decode_hex(slice<Unit> input, usize limit, Write write) -> CodecProgress {
  if (input.len() % usize(2) != usize())
    return {{}, {}, CodecIssue::Length, input.len()};
  CodecProgress result;
  while (result.read < input.len() && result.written < limit) {
    auto digit = [&](usize index) {
      auto c = input[index].to_primitive();
      return c > 127 ? None<u8>() : rstd::ascii::digit_value(u8(c), u8(16));
    };
    auto hi = digit(result.read);
    if (!hi)
      return {result.read, result.written, CodecIssue::Character, result.read};
    auto lo = digit(result.read + usize(1));
    if (!lo)
      return {result.read, result.written, CodecIssue::Character,
              result.read + usize(1)};
    write(result.written, u8((hi->to_primitive() << 4) | lo->to_primitive()));
    ++result.written;
    result.read += usize(2);
  }
  return result;
}
} // namespace licrypto

export namespace licrypto {
template <class Unit>
auto hex_decode_into(slice<Unit> input, mut_ref<u8[]> output) -> CodecProgress {
  return decode_hex(input, output.len(),
                    [&](usize index, u8 byte) { output[index] = byte; });
}
template <class Unit, class A>
auto hex_decode_into(slice<Unit> input, ::alloc::vec::Vec<u8, A> &output)
    -> CodecProgress {
  return decode_hex(input, input.len(),
                    [&](usize, u8 byte) { output.push(rstd::move(byte)); });
}
} // namespace licrypto
