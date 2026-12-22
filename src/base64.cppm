module;
#include <rstd/enum.hpp>

export module licrypto:base64;

export import :encoding;
import rstd;

using namespace rstd::prelude;
using namespace rstd::literals;
using ::alloc::string::String;
using ::alloc::vec::Vec;

export namespace licrypto {

class Base64DecodeError {
  RSTD_ENUM(Base64DecodeError, (Length, (usize actual;)),
            (Character, (usize index;)), (Padding, (usize index;)),
            (TrailingBits, (usize index;)))
};

enum class Base64Tail { Strict, Loose, Stop };
struct Base64Options {
  bool url{};
  bool omit_padding{};
  Base64Tail last{Base64Tail::Strict};
  bool ignore_whitespace{};
};
} // namespace licrypto

namespace licrypto {
template <class Append>
void encode_base64(slice<u8> input, Base64Options options, Append append) {
  auto alphabet =
      options.url
          ? "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"_bytes
          : "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"_bytes;
  for (usize i{}; i < input.len();) {
    unsigned chunk = 0;
    unsigned count = 0;
    while (count < 3 && i < input.len()) {
      chunk |= unsigned(input[i].to_primitive()) << (16 - 8 * count);
      ++i;
      ++count;
    }
    for (unsigned j = 0; j <= count; ++j)
      append(alphabet[usize((chunk >> (18 - j * 6)) & 63)]);
    if (!options.omit_padding)
      while (count++ < 3)
        append(u8('='));
  }
}

inline auto base64_digit(unsigned c, bool url) -> unsigned {
  if (c >= 'A' && c <= 'Z')
    return c - 'A';
  if (c >= 'a' && c <= 'z')
    return c - 'a' + 26;
  if (c >= '0' && c <= '9')
    return c - '0' + 52;
  if (c == (url ? '-' : '+'))
    return 62;
  if (c == (url ? '_' : '/'))
    return 63;
  return 64;
}

inline auto whitespace(unsigned c) -> bool {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f';
}

template <class Unit, class Write>
auto decode_base64(slice<Unit> input, usize limit, Base64Options options,
                   Write write) -> CodecProgress {
  CodecProgress result;
  auto invalid = [&](CodecIssue issue, usize at) {
    return CodecProgress{result.read, result.written, issue, at};
  };
  usize pos{};
  auto skip = [&] {
    if (options.ignore_whitespace)
      while (pos < input.len() && whitespace(input[pos].to_primitive()))
        ++pos;
  };
  while (result.written < limit) {
    unsigned chunk = 0;
    unsigned digits = 0;
    usize previous{};
    while (digits < 4) {
      skip();
      if (pos == input.len()) {
        if (digits == 0)
          return {pos, result.written};
        if (options.last == Base64Tail::Stop)
          return result;
        if (options.last == Base64Tail::Strict || digits == 1)
          return invalid(CodecIssue::Length, pos);
        break;
      }
      auto index = pos;
      auto c = input[pos].to_primitive();
      ++pos;
      if (c == '=') {
        if (digits < 2)
          return invalid(CodecIssue::Padding, index);
        skip();
        if (digits == 2) {
          if (pos == input.len() && options.last == Base64Tail::Stop)
            return result;
          if (pos == input.len() || input[pos] != Unit('='))
            return invalid(CodecIssue::Padding, index);
          ++pos;
          skip();
        }
        if (pos != input.len())
          return invalid(CodecIssue::Padding, index);
        if (options.last == Base64Tail::Strict &&
            (chunk & (digits == 2 ? 15 : 3)))
          return invalid(CodecIssue::TrailingBits, previous);
        break;
      }
      if (digits >= 2 && limit - result.written == usize(digits - 1))
        return result;
      auto digit = base64_digit(c, options.url);
      if (digit == 64) {
        // The strict string API diagnoses leading padding before invalid data.
        if (!digits && !options.ignore_whitespace && pos < input.len() &&
            input[pos] == Unit('='))
          return invalid(CodecIssue::Padding, pos);
        return invalid(CodecIssue::Character, index);
      }
      previous = index;
      chunk = (chunk << 6) | digit;
      ++digits;
    }
    // Validate padding and trailing bits before committing any part of a group.
    chunk <<= (4 - digits) * 6;
    for (unsigned i = 0; i < digits - 1; ++i) {
      write(result.written, u8((chunk >> (16 - 8 * i)) & 255));
      ++result.written;
    }
    result.read = pos;
  }
  return result;
}
} // namespace licrypto

export namespace licrypto {
template <class Unit = u8, class A = ::alloc::Global>
auto base64_encode_units(slice<u8> input, Base64Options options = {},
                         A allocator = {}) -> Vec<Unit, A> {
  auto output = Vec<Unit, A>::with_capacity_in(
      (input.len() + usize(2)) / usize(3) * usize(4), rstd::move(allocator));
  encode_base64(input, options,
                [&](u8 byte) { output.push(Unit(byte.to_primitive())); });
  return output;
}

auto base64_encode(slice<u8> input) -> String {
  auto result = String::make();
  result.reserve((input.len() + usize(2)) / usize(3) * usize(4));
  encode_base64(input, {}, [&](u8 byte) {
    result.push_ascii(static_cast<char>(byte.to_primitive()));
  });
  return result;
}

auto base64_encode(ref<str> input) -> String {
  return base64_encode(input.as_bytes());
}

template <class Unit>
auto base64_decode_into(slice<Unit> input, mut_ref<u8[]> output,
                        Base64Options options = {}) -> CodecProgress {
  return decode_base64(input, output.len(), options,
                       [&](usize index, u8 byte) { output[index] = byte; });
}

template <class Unit, class Byte, class A>
auto base64_decode_into(slice<Unit> input, Vec<Byte, A> &output,
                        Base64Options options = {}) -> CodecProgress {
  return decode_base64(input, input.len(), options, [&](usize, u8 byte) {
    output.push(Byte(byte.to_primitive()));
  });
}

auto base64_decode(ref<str> input) -> Result<Vec<u8>, Base64DecodeError> {
  if (input.len() % usize(4) != usize())
    return Err(Base64DecodeError::Length(input.len()));
  auto result = Vec<u8>::with_capacity(input.len() / usize(4) * usize(3));
  auto decoded = base64_decode_into(input.as_bytes(), result);
  switch (decoded.issue) {
  case CodecIssue::Length:
    return Err(Base64DecodeError::Length(input.len()));
  case CodecIssue::Padding:
    return Err(Base64DecodeError::Padding(decoded.index));
  case CodecIssue::Character:
    return Err(Base64DecodeError::Character(decoded.index));
  case CodecIssue::TrailingBits:
    return Err(Base64DecodeError::TrailingBits(decoded.index));
  case CodecIssue::None:
    return Ok(rstd::move(result));
  }
  rstd::unreachable();
}
} // namespace licrypto
export namespace rstd {

template <>
struct Impl<fmt::Display, licrypto::Base64DecodeError>
    : ImplBase<licrypto::Base64DecodeError> {
  auto fmt(fmt::Formatter &formatter) const -> bool {
    const auto &error = this->self();
    if (error.is_Length()) {
      return formatter.write_fmt(fmt::Arguments::make(
          "Base64 input length must be a multiple of 4; found {}",
          error.as_Length().actual));
    }
    if (error.is_Character()) {
      return formatter.write_fmt(fmt::Arguments::make(
          "Base64 input contains an invalid character at byte {}",
          error.as_Character().index));
    }
    if (error.is_Padding()) {
      return formatter.write_fmt(fmt::Arguments::make(
          "Base64 input contains invalid padding at byte {}",
          error.as_Padding().index));
    }
    return formatter.write_fmt(fmt::Arguments::make(
        "Base64 input contains non-zero trailing bits at byte {}",
        error.as_TrailingBits().index));
  }
};

template <>
struct Impl<fmt::Debug, licrypto::Base64DecodeError>
    : ImplBase<licrypto::Base64DecodeError> {
  auto fmt(fmt::Formatter &formatter) const -> bool {
    return as<fmt::Display>(this->self()).fmt(formatter);
  }
};

template <> struct Impl<error::Error, licrypto::Base64DecodeError> {};

} // namespace rstd
