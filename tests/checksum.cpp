#include <rstd/test/gtest.hpp>
import licrypto;
import rstd;
using namespace rstd::prelude;
using namespace rstd::literals;

TEST(Checksum, KnownValues) {
  EXPECT_EQ(licrypto::crc32_ieee(""_bytes), u32(0));
  EXPECT_EQ(licrypto::adler32(""_bytes), u32(1));
  EXPECT_EQ(licrypto::crc32_ieee("123456789"_bytes), u32(0xcbf43926u));
  EXPECT_EQ(licrypto::adler32("123456789"_bytes), u32(0x091e01deu));
}

TEST(Checksum, Crc32AcrossByteRange) {
  array<u8, 256> bytes;
  for (unsigned index = 0; index < 256; ++index)
    bytes[usize(index)] = u8(index);
  auto input = bytes.as_slice();
  EXPECT_EQ(licrypto::crc32_ieee(input), u32(0x29058c73u));

  auto crc = licrypto::Crc32Ieee::make();
  crc.update(input.subslice(usize(), usize(127)));
  crc.update(input.subslice(usize(127), usize(129)));
  EXPECT_EQ(crc.value(), u32(0x29058c73u));
}

TEST(Checksum, Crc32UnalignedBlocksAndTails) {
  array<u8, 260> bytes;
  for (unsigned index = 0; index < 260; ++index)
    bytes[usize(index)] = u8((index * 73 + 19) & 255u);
  const auto input = bytes.as_slice().subslice(usize(1), usize(259));
  EXPECT_EQ(licrypto::crc32_ieee(input), u32(0x5c86b164u));

  for (usize split; split < usize(32); ++split) {
    auto state = licrypto::Crc32Ieee::make();
    state.update(input.subslice(usize(), split));
    state.update({});
    state.update(input.subslice(split, input.len() - split));
    EXPECT_EQ(state.value(), u32(0x5c86b164u));
  }
}

TEST(Checksum, SplitCopyAndReset) {
  auto crc = licrypto::Crc32Ieee::make();
  auto adler = licrypto::Adler32::make();
  crc.update("1234"_bytes);
  adler.update("1234"_bytes);
  auto crc_copy = crc;
  auto adler_copy = adler;
  crc_copy.update("56789"_bytes);
  adler_copy.update("56789"_bytes);
  EXPECT_EQ(crc_copy.value(), u32(0xcbf43926u));
  EXPECT_EQ(adler_copy.value(), u32(0x091e01deu));
  EXPECT_EQ(crc.value(), licrypto::crc32_ieee("1234"_bytes));
  EXPECT_EQ(adler.value(), licrypto::adler32("1234"_bytes));
  crc.reset();
  adler.reset();
  EXPECT_EQ(crc.value(), u32(0));
  EXPECT_EQ(adler.value(), u32(1));
  array<u8, 12000> bytes;
  for (auto byte : bytes)
    byte = u8(255);
  adler.update(bytes.as_slice());
  EXPECT_EQ(adler.value(), u32(0x09b1b3d3u));
}

TEST(Checksum, Adler32AcrossVectorAndModulusBoundaries) {
  array<u8, 5601> bytes;
  for (unsigned index = 0; index < 5601; ++index)
    bytes[usize(index)] = u8((index * 29 + index / 7 * 11) & 255u);
  const auto input = bytes.as_slice();
  EXPECT_EQ(licrypto::adler32(input), u32(0x4fffe2d7u));

  for (const auto split : {31u, 32u, 33u, 5551u, 5552u, 5553u}) {
    auto state = licrypto::Adler32::make();
    state.update(input.subslice(usize(), usize(split)));
    state.update({});
    state.update(input.subslice(usize(split), input.len() - usize(split)));
    EXPECT_EQ(state.value(), u32(0x4fffe2d7u));
  }
}
