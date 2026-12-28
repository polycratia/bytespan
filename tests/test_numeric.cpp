// The edge cases and failure modes of the typed fields added most recently:
// signed integers, zigzag varints and floating point. Each is built on an
// unsigned read or write, so what is checked here is that nothing is lost on
// the way through: every shortfall is refused with the field's own width, a
// refused write leaves the buffer alone, and the bits at the ends of each type
// arrive as they were sent.
#include "bytespan/bytespan.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <limits>
#include <optional>
#include <span>
#include <vector>

#include "harness.hpp"

using namespace bytespan;

namespace compile_time {

constexpr bool an_f64_keeps_the_sign_of_a_zero() {
    constexpr std::array<std::byte, 8> input{
        std::byte{0x00}, std::byte{0x00}, std::byte{0x00}, std::byte{0x00},
        std::byte{0x00}, std::byte{0x00}, std::byte{0x00}, std::byte{0x80}};
    reader r{input};

    const auto value = r.f64(endian::little);
    if (!value.has_value()) return false;
    if (std::bit_cast<std::uint64_t>(*value) != 0x8000000000000000ull) return false;
    return r.expect_end() && r.ok();
}

constexpr bool a_truncated_f64_is_refused() {
    constexpr std::array<std::byte, 7> input{};
    reader r{input};

    if (r.f64(endian::big).has_value()) return false;
    if (r.ok() || r.offset() != 0 || r.remaining() != 0) return false;

    const auto why = r.refused();
    return why.has_value() && why->offset == 0 && why->why == reason::short_input &&
           why->wanted == 8 && why->available == 7;
}

static_assert(an_f64_keeps_the_sign_of_a_zero());
static_assert(a_truncated_f64_is_refused());

}  // namespace compile_time

namespace {

constexpr std::byte untouched{0xEE};

std::vector<std::byte> raw(std::initializer_list<int> values) {
    std::vector<std::byte> out;
    out.reserve(values.size());
    for (int value : values) out.push_back(static_cast<std::byte>(value));
    return out;
}

bool refused_with(const std::optional<refusal>& record, std::size_t offset, reason why,
                  std::size_t wanted, std::size_t available) {
    return record.has_value() && record->offset == offset && record->why == why &&
           record->wanted == wanted && record->available == available;
}

bool all_untouched(std::span<const std::byte> bytes) {
    return std::all_of(bytes.begin(), bytes.end(),
                       [](std::byte value) { return value == untouched; });
}

// Every length from nothing up to exactly enough, behind one byte already
// consumed so that the offset in the record cannot be right by accident.
template <typename Read>
void reads_only_a_whole_field(std::size_t width, Read read) {
    for (std::size_t available = 0; available <= width; ++available) {
        const std::vector<std::byte> input(1 + available, std::byte{0xFF});
        reader r{input};
        CHECK(r.skip(1));

        if (available == width) {
            CHECK(read(r));
            CHECK(r.expect_end());
            continue;
        }
        CHECK(!read(r));
        CHECK(!r.ok());
        CHECK(r.offset() == 1);
        CHECK(r.remaining() == 0);
        CHECK(refused_with(r.refused(), 1, reason::short_input, width, available));
    }
}

template <typename Write>
void writes_only_a_whole_field(std::size_t width, Write write) {
    for (std::size_t available = 0; available <= width; ++available) {
        std::vector<std::byte> buffer(1 + available, untouched);
        writer w{buffer};
        CHECK(w.u8(0x2A));

        if (available == width) {
            CHECK(write(w));
            CHECK(w.ok());
            CHECK(w.remaining() == 0);
            continue;
        }
        CHECK(!write(w));
        CHECK(!w.ok());
        CHECK(w.written() == 1);
        CHECK(all_untouched(std::span<const std::byte>(buffer).subspan(1)));
        CHECK(refused_with(w.refused(), 1, reason::no_room, width, available));
    }
}

void a_typed_read_refuses_every_shortfall_with_its_own_width() {
    reads_only_a_whole_field(1, [](reader& r) { return r.i8().has_value(); });
    for (const endian order : {endian::big, endian::little}) {
        reads_only_a_whole_field(2, [order](reader& r) { return r.i16(order).has_value(); });
        reads_only_a_whole_field(4, [order](reader& r) { return r.i32(order).has_value(); });
        reads_only_a_whole_field(8, [order](reader& r) { return r.i64(order).has_value(); });
        reads_only_a_whole_field(4, [order](reader& r) { return r.f32(order).has_value(); });
        reads_only_a_whole_field(8, [order](reader& r) { return r.f64(order).has_value(); });
    }
}

void a_typed_write_without_room_leaves_the_buffer_alone() {
    writes_only_a_whole_field(1, [](writer& w) { return w.i8(-1); });
    for (const endian order : {endian::big, endian::little}) {
        writes_only_a_whole_field(2, [order](writer& w) { return w.i16(-1, order); });
        writes_only_a_whole_field(4, [order](writer& w) { return w.i32(-1, order); });
        writes_only_a_whole_field(8, [order](writer& w) { return w.i64(-1, order); });
        writes_only_a_whole_field(4, [order](writer& w) { return w.f32(0.1f, order); });
        writes_only_a_whole_field(8, [order](writer& w) { return w.f64(0.1, order); });
    }
}

// Each of these reads would have fitted in the nine bytes that are there, so
// the only thing refusing them is the failure that came before.
void a_poisoned_reader_refuses_every_typed_read() {
    const std::vector<std::byte> input(9);
    reader r{input};
    CHECK(!r.bytes(10).has_value());

    CHECK(!r.i8().has_value());
    CHECK(!r.i16(endian::big).has_value());
    CHECK(!r.i32(endian::big).has_value());
    CHECK(!r.i64(endian::big).has_value());
    CHECK(!r.f32(endian::big).has_value());
    CHECK(!r.f64(endian::big).has_value());
    CHECK(!r.varint_i64().has_value());
    CHECK(r.offset() == 0);
    CHECK(refused_with(r.refused(), 0, reason::short_input, 10, 9));
}

void a_poisoned_writer_refuses_every_typed_write() {
    const std::vector<std::byte> too_much(10);
    std::vector<std::byte> buffer(9, untouched);
    writer w{buffer};
    CHECK(!w.bytes(too_much));

    CHECK(!w.i8(0));
    CHECK(!w.i16(0, endian::big));
    CHECK(!w.i32(0, endian::big));
    CHECK(!w.i64(0, endian::big));
    CHECK(!w.f32(0.0f, endian::big));
    CHECK(!w.f64(0.0, endian::big));
    CHECK(!w.varint_i64(0));
    CHECK(w.written() == 0);
    CHECK(all_untouched(buffer));
    CHECK(refused_with(w.refused(), 0, reason::no_room, 10, 9));
}

// The largest value and the smallest differ in every bit, and in little-endian
// order the sign sits in the last byte rather than the first.
void the_ends_of_each_signed_type_are_read_in_little_endian_order() {
    const auto narrow = raw({0x7F, 0x80});
    reader eight{narrow};
    CHECK(eight.i8() == 127);
    CHECK(eight.i8() == -128);
    CHECK(eight.expect_end());

    const auto shorts = raw({0xFF, 0x7F, 0x00, 0x80});
    reader sixteen{shorts};
    CHECK(sixteen.i16(endian::little) == INT16_MAX);
    CHECK(sixteen.i16(endian::little) == INT16_MIN);
    CHECK(sixteen.expect_end());

    const auto words = raw({0xFF, 0xFF, 0xFF, 0x7F, 0x00, 0x00, 0x00, 0x80});
    reader thirty_two{words};
    CHECK(thirty_two.i32(endian::little) == INT32_MAX);
    CHECK(thirty_two.i32(endian::little) == INT32_MIN);
    CHECK(thirty_two.expect_end());

    const auto wides = raw({0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F,
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80});
    reader sixty_four{wides};
    CHECK(sixty_four.i64(endian::little) == INT64_MAX);
    CHECK(sixty_four.i64(endian::little) == INT64_MIN);
    CHECK(sixty_four.expect_end());
}

// Zigzag spends one bit on the sign, so n groups hold -2^(7n-1) up to
// 2^(7n-1)-1. One step past either end costs another group, and a writer one
// byte short of any of them writes none of it.
void zigzag_varints_grow_at_the_same_magnitude_on_both_sides_of_zero() {
    for (std::size_t groups = 1; groups <= 9; ++groups) {
        const std::int64_t edge = std::int64_t{1} << (7 * groups - 1);
        const struct {
            std::int64_t value;
            std::size_t size;
        } cases[] = {
            {edge - 1, groups},
            {-edge, groups},
            {edge, groups + 1},
            {-edge - 1, groups + 1},
        };

        for (const auto& one : cases) {
            std::array<std::byte, 10> buffer{};
            buffer.fill(untouched);

            writer tight{std::span(buffer).first(one.size - 1)};
            CHECK(!tight.varint_i64(one.value));
            CHECK(tight.written() == 0);
            CHECK(all_untouched(buffer));
            CHECK(refused_with(tight.refused(), 0, reason::no_room, one.size, one.size - 1));

            writer exact{std::span(buffer).first(one.size)};
            CHECK(exact.varint_i64(one.value));
            CHECK(exact.written() == one.size);
            CHECK(exact.remaining() == 0);

            reader r{exact.view()};
            CHECK(r.varint_i64() == one.value);
            CHECK(r.expect_end());
        }
    }
}

// The signed read has no refusals of its own: too large, padded in the last
// group, and cut short are the unsigned varint's records at the same offset.
void a_refused_zigzag_varint_keeps_the_unsigned_record() {
    const auto wrapping =
        raw({0x2A, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02});
    reader large{wrapping};
    CHECK(large.skip(1));
    CHECK(!large.varint_i64().has_value());
    CHECK(large.offset() == 1);
    CHECK(refused_with(large.refused(), 1, reason::overflow, 0, 10));

    const auto padded =
        raw({0x2A, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00});
    reader tenth{padded};
    CHECK(tenth.skip(1));
    CHECK(!tenth.varint_i64().has_value());
    CHECK(tenth.offset() == 1);
    CHECK(refused_with(tenth.refused(), 1, reason::non_canonical, 0, 10));

    const auto cut = raw({0x2A, 0xFF, 0xFF});
    reader truncated{cut};
    CHECK(truncated.skip(1));
    CHECK(!truncated.varint_i64().has_value());
    CHECK(truncated.offset() == 1);
    CHECK(refused_with(truncated.refused(), 1, reason::short_input, 3, 2));
}

// The patterns most likely to be tidied up by something in between: subnormals,
// the largest finite value, signalling NaNs, and a NaN with every bit set. The
// bytes have to match an integer write of the same bits, at an odd offset.
void f32_carries_every_kind_of_bit_pattern() {
    for (const std::uint32_t bits : {0x00000001u, 0x807FFFFFu, 0x7F7FFFFFu, 0x7F800001u,
                                     0xFFA01234u, 0xFFFFFFFFu}) {
        for (const endian order : {endian::big, endian::little}) {
            std::array<std::byte, 5> as_float{};
            std::array<std::byte, 5> as_integer{};
            writer floating{as_float};
            writer integer{as_integer};
            CHECK(floating.u8(0x2A));
            CHECK(floating.f32(std::bit_cast<float>(bits), order));
            CHECK(integer.u8(0x2A));
            CHECK(integer.u32(bits, order));
            CHECK(as_float == as_integer);

            reader r{as_integer};
            CHECK(r.skip(1));
            const auto value = r.f32(order);
            CHECK(value.has_value() && std::bit_cast<std::uint32_t>(*value) == bits);
            CHECK(r.expect_end());
        }
    }
}

void f64_carries_every_kind_of_bit_pattern() {
    for (const std::uint64_t bits :
         {0x0000000000000001ull, 0x800FFFFFFFFFFFFFull, 0x7FEFFFFFFFFFFFFFull,
          0x7FF0000000000001ull, 0xFFF40000DEADBEEFull, 0xFFFFFFFFFFFFFFFFull}) {
        for (const endian order : {endian::big, endian::little}) {
            std::array<std::byte, 9> as_float{};
            std::array<std::byte, 9> as_integer{};
            writer floating{as_float};
            writer integer{as_integer};
            CHECK(floating.u8(0x2A));
            CHECK(floating.f64(std::bit_cast<double>(bits), order));
            CHECK(integer.u8(0x2A));
            CHECK(integer.u64(bits, order));
            CHECK(as_float == as_integer);

            reader r{as_integer};
            CHECK(r.skip(1));
            const auto value = r.f64(order);
            CHECK(value.has_value() && std::bit_cast<std::uint64_t>(*value) == bits);
            CHECK(r.expect_end());
        }
    }
}

// The smallest value each type can hold is one bit away from zero, and has to
// come back as itself rather than as the zero next to it.
void the_smallest_subnormals_are_not_flushed_to_zero() {
    const auto data = raw({0x00, 0x00, 0x00, 0x01,
                           0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01});
    reader r{data};
    CHECK(r.f32(endian::big) == std::numeric_limits<float>::denorm_min());
    CHECK(r.f64(endian::big) == std::numeric_limits<double>::denorm_min());
    CHECK(r.expect_end());
}

}  // namespace

int main() {
    a_typed_read_refuses_every_shortfall_with_its_own_width();
    a_typed_write_without_room_leaves_the_buffer_alone();
    a_poisoned_reader_refuses_every_typed_read();
    a_poisoned_writer_refuses_every_typed_write();
    the_ends_of_each_signed_type_are_read_in_little_endian_order();
    zigzag_varints_grow_at_the_same_magnitude_on_both_sides_of_zero();
    a_refused_zigzag_varint_keeps_the_unsigned_record();
    f32_carries_every_kind_of_bit_pattern();
    f64_carries_every_kind_of_bit_pattern();
    the_smallest_subnormals_are_not_flushed_to_zero();
    return harness::report("bytespan numeric");
}
