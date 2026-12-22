// Signed fields. Two's complement is the only representation C++20 allows and
// the conversion from the unsigned value of the same width is defined rather
// than implementation-defined, so the published bytes of a negative field have
// exactly one reading — these tests check that reading against those bytes,
// not against whatever the pair happens to agree on. Zigzag varints are held
// to the same standard: one value, one spelling, checked byte for byte.
#include "bytespan/bytespan.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "harness.hpp"

using namespace bytespan;

namespace compile_time {

// A signed read is the unsigned one reinterpreted, and the compiler agrees
// about the value. Bounds are unchanged, so a truncated signed read refuses
// with the record of the field it is — and could not reach past the span even
// if it tried, because this is constant evaluation.
constexpr bool a_signed_integer_is_its_two_s_complement_bytes() {
    constexpr std::array<std::byte, 5> input{std::byte{0xFF}, std::byte{0xFF},
                                             std::byte{0xFF}, std::byte{0xFF},
                                             std::byte{0xFE}};
    reader r{input};

    if (r.i8() != -1) return false;
    if (r.i32(endian::big) != -2) return false;
    if (!r.expect_end() || !r.ok()) return false;

    reader truncated{std::span(input).first(3)};
    if (truncated.i32(endian::big).has_value()) return false;
    if (truncated.ok() || truncated.offset() != 0) return false;

    const auto why = truncated.refused();
    return why.has_value() && why->offset == 0 && why->why == reason::short_input &&
           why->wanted == 4 && why->available == 3;
}

// Zigzag alternates sign as the unsigned value counts up, which is what keeps
// a small negative number as short as a small positive one.
constexpr bool zigzag_varints_alternate_in_sign() {
    constexpr std::array<std::byte, 4> input{std::byte{0x00}, std::byte{0x01},
                                             std::byte{0x02}, std::byte{0x03}};
    reader r{input};

    if (r.varint_i64() != 0) return false;
    if (r.varint_i64() != -1) return false;
    if (r.varint_i64() != 1) return false;
    if (r.varint_i64() != -2) return false;
    return r.expect_end() && r.ok();
}

static_assert(a_signed_integer_is_its_two_s_complement_bytes());
static_assert(zigzag_varints_alternate_in_sign());

}  // namespace compile_time

namespace {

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

void signed_integers_read_their_two_s_complement_bytes() {
    const auto negative_one = raw({0xFF});
    reader narrow{negative_one};
    CHECK(narrow.i8() == -1);
    CHECK(narrow.expect_end());

    const auto floor16 = raw({0x80, 0x00});
    reader big{floor16};
    CHECK(big.i16(endian::big) == INT16_MIN);
    reader little{floor16};
    CHECK(little.i16(endian::little) == 128);

    const auto minus_two = raw({0xFF, 0xFF, 0xFF, 0xFE});
    reader wide{minus_two};
    CHECK(wide.i32(endian::big) == -2);
    reader flipped{minus_two};
    CHECK(flipped.i32(endian::little) == -16777217);

    const auto floor64 = raw({0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00});
    reader deep{floor64};
    CHECK(deep.i64(endian::big) == INT64_MIN);
    CHECK(deep.expect_end());

    // The signed read consumes the same bytes as the unsigned one, so the two
    // can never disagree about where the next field starts.
    const auto shared = raw({0xFF, 0xFE});
    reader as_signed{shared};
    reader as_unsigned{shared};
    CHECK(as_signed.i16(endian::big) == -2);
    CHECK(as_unsigned.u16(endian::big) == 0xFFFEu);
    CHECK(as_signed.offset() == as_unsigned.offset());
}

void signed_integers_round_trip_through_the_writer() {
    for (const endian order : {endian::big, endian::little}) {
        std::array<std::byte, 32> buffer{};
        writer w{buffer};

        CHECK(w.i8(-128));
        CHECK(w.i16(INT16_MIN, order));
        CHECK(w.i32(-2, order));
        CHECK(w.i64(INT64_MAX, order));
        CHECK(w.ok());
        CHECK(w.written() == 15);

        reader r{w.view()};
        CHECK(r.i8() == -128);
        CHECK(r.i16(order) == INT16_MIN);
        CHECK(r.i32(order) == -2);
        CHECK(r.i64(order) == INT64_MAX);
        CHECK(r.expect_end());
    }

    // And the bytes on the wire are the published ones, in the order asked for.
    std::array<std::byte, 8> buffer{};
    writer w{buffer};
    CHECK(w.i32(-2, endian::big));
    CHECK(w.i32(-2, endian::little));
    const auto expected = raw({0xFF, 0xFF, 0xFF, 0xFE, 0xFE, 0xFF, 0xFF, 0xFF});
    CHECK(std::equal(w.view().begin(), w.view().end(), expected.begin()));
}

// Signedness changes nothing about bounds: the refusal names the field, and a
// poisoned cursor stays poisoned even for a signed read that would have fitted.
void a_truncated_signed_read_is_refused_at_its_own_offset() {
    const auto data = raw({0x01, 0xFF, 0xFF});
    reader r{data};

    CHECK(r.i8() == 1);
    CHECK(!r.i32(endian::big).has_value());
    CHECK(r.offset() == 1);
    CHECK(r.remaining() == 0);
    CHECK(refused_with(r.refused(), 1, reason::short_input, 4, 2));
    CHECK(!r.i16(endian::big).has_value());
    CHECK(refused_with(r.refused(), 1, reason::short_input, 4, 2));

    std::array<std::byte, 3> buffer{};
    writer w{buffer};
    CHECK(w.i8(-1));
    CHECK(!w.i32(-1, endian::big));
    CHECK(!w.ok());
    CHECK(w.written() == 1);
    CHECK(refused_with(w.refused(), 1, reason::no_room, 4, 2));
    CHECK(buffer[1] == std::byte{0});
}

// The two ends of the type are the two largest zigzag values, one apart, so
// they need all ten groups and differ only in the lowest bit of the first.
void the_extreme_zigzag_varints_round_trip_through_their_exact_bytes() {
    const struct {
        std::int64_t value;
        std::vector<std::byte> encoded;
    } cases[] = {
        {INT64_MAX, raw({0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01})},
        {INT64_MIN, raw({0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01})},
    };

    for (const auto& one : cases) {
        std::array<std::byte, 16> buffer{};
        writer w{buffer};
        CHECK(w.varint_i64(one.value));
        CHECK(w.ok());
        CHECK(w.written() == 10);
        CHECK(std::equal(w.view().begin(), w.view().end(), one.encoded.begin(),
                         one.encoded.end()));

        reader r{one.encoded};
        CHECK(r.varint_i64() == one.value);
        CHECK(r.expect_end());
        CHECK(r.ok());
    }
}

// 0x81 0x00 is -1 written the long way. The signed read goes through the
// unsigned one, so it is refused the same way and at the same place: the
// varint's first byte, not the byte that padded it.
void a_padded_zigzag_varint_is_refused_at_its_first_byte() {
    const auto data = raw({0x2A, 0x81, 0x00});
    reader r{data};

    CHECK(r.u8() == 0x2Au);
    CHECK(!r.varint_i64().has_value());
    CHECK(!r.ok());
    CHECK(r.offset() == 1);
    CHECK(r.remaining() == 0);
    CHECK(refused_with(r.refused(), 1, reason::non_canonical, 0, 2));
}

// -64 is the last negative value one byte can hold, so -65 needs two and a
// writer with room for one writes neither of them.
void a_zigzag_varint_without_room_writes_nothing() {
    std::array<std::byte, 1> buffer{};
    writer w{buffer};

    CHECK(!w.varint_i64(-65));
    CHECK(!w.ok());
    CHECK(w.written() == 0);
    CHECK(buffer[0] == std::byte{0});
    CHECK(refused_with(w.refused(), 0, reason::no_room, 2, 1));

    writer fits{buffer};
    CHECK(fits.varint_i64(-64));
    CHECK(fits.written() == 1);
    CHECK(buffer[0] == std::byte{0x7F});
}

}  // namespace

int main() {
    signed_integers_read_their_two_s_complement_bytes();
    signed_integers_round_trip_through_the_writer();
    a_truncated_signed_read_is_refused_at_its_own_offset();
    the_extreme_zigzag_varints_round_trip_through_their_exact_bytes();
    a_padded_zigzag_varint_is_refused_at_its_first_byte();
    a_zigzag_varint_without_room_writes_nothing();
    return harness::report("bytespan signed");
}
