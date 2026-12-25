// Floating point fields. A float on the wire is its IEEE 754 bits in one byte
// order or the other, so every value here is checked against its published byte
// pattern, and compared as bits wherever == would hide a difference: a NaN
// equals nothing, itself included, and -0.0 equals 0.0.
#include "bytespan/bytespan.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <vector>

#include "harness.hpp"

using namespace bytespan;

namespace compile_time {

constexpr bool one_is_read_from_its_published_bytes() {
    constexpr std::array<std::byte, 4> input{std::byte{0x3F}, std::byte{0x80},
                                             std::byte{0x00}, std::byte{0x00}};
    reader r{input};

    if (r.f32(endian::big) != 1.0f) return false;
    return r.expect_end() && r.ok();
}

static_assert(one_is_read_from_its_published_bytes());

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

// The patterns below are written big-endian, the way they are published.
std::vector<std::byte> in_order(std::vector<std::byte> big, endian order) {
    if (order == endian::little) std::reverse(big.begin(), big.end());
    return big;
}

void f32_round_trips_through_its_published_bytes() {
    const struct {
        std::uint32_t bits;
        float value;
        std::vector<std::byte> big;
    } cases[] = {
        {0x80000000u, -0.0f, raw({0x80, 0x00, 0x00, 0x00})},
        {0x7F800000u, std::numeric_limits<float>::infinity(), raw({0x7F, 0x80, 0x00, 0x00})},
        {0x7FC01234u, std::bit_cast<float>(std::uint32_t{0x7FC01234u}),
         raw({0x7F, 0xC0, 0x12, 0x34})},
        {0x3DCCCCCDu, 0.1f, raw({0x3D, 0xCC, 0xCC, 0xCD})},
    };

    for (const auto& one : cases) {
        for (const endian order : {endian::big, endian::little}) {
            const auto wire = in_order(one.big, order);

            std::array<std::byte, 4> buffer{};
            writer w{buffer};
            CHECK(w.f32(one.value, order));
            CHECK(w.ok());
            CHECK(w.written() == 4);
            CHECK(std::equal(buffer.begin(), buffer.end(), wire.begin(), wire.end()));

            reader r{wire};
            const auto value = r.f32(order);
            CHECK(value.has_value());
            CHECK(value.has_value() && std::bit_cast<std::uint32_t>(*value) == one.bits);
            CHECK(r.expect_end());
        }
    }
}

void f64_round_trips_through_its_published_bytes() {
    const struct {
        std::uint64_t bits;
        double value;
        std::vector<std::byte> big;
    } cases[] = {
        {0x8000000000000000ull, -0.0, raw({0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})},
        {0x7FF0000000000000ull, std::numeric_limits<double>::infinity(),
         raw({0x7F, 0xF0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})},
        {0x7FF80000DEADBEEFull, std::bit_cast<double>(std::uint64_t{0x7FF80000DEADBEEFull}),
         raw({0x7F, 0xF8, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF})},
        {0x3FB999999999999Aull, 0.1, raw({0x3F, 0xB9, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9A})},
    };

    for (const auto& one : cases) {
        for (const endian order : {endian::big, endian::little}) {
            const auto wire = in_order(one.big, order);

            std::array<std::byte, 8> buffer{};
            writer w{buffer};
            CHECK(w.f64(one.value, order));
            CHECK(w.ok());
            CHECK(w.written() == 8);
            CHECK(std::equal(buffer.begin(), buffer.end(), wire.begin(), wire.end()));

            reader r{wire};
            const auto value = r.f64(order);
            CHECK(value.has_value());
            CHECK(value.has_value() && std::bit_cast<std::uint64_t>(*value) == one.bits);
            CHECK(r.expect_end());
        }
    }
}

// The same special values as the caller's arithmetic sees them: the sign of a
// zero is still there to be asked about, and a NaN is still a NaN.
void special_values_keep_their_meaning() {
    for (const endian order : {endian::big, endian::little}) {
        std::array<std::byte, 36> buffer{};
        writer w{buffer};
        CHECK(w.f32(-0.0f, order));
        CHECK(w.f64(-0.0, order));
        CHECK(w.f32(-std::numeric_limits<float>::infinity(), order));
        CHECK(w.f64(std::numeric_limits<double>::infinity(), order));
        CHECK(w.f32(std::numeric_limits<float>::quiet_NaN(), order));
        CHECK(w.f64(std::numeric_limits<double>::quiet_NaN(), order));
        CHECK(w.ok());
        CHECK(w.remaining() == 0);

        reader r{w.view()};
        const auto zero32 = r.f32(order);
        const auto zero64 = r.f64(order);
        const auto infinity32 = r.f32(order);
        const auto infinity64 = r.f64(order);
        const auto nan32 = r.f32(order);
        const auto nan64 = r.f64(order);
        CHECK(r.expect_end());
        CHECK(r.ok());
        if (!r.ok()) return;

        CHECK(*zero32 == 0.0f);
        CHECK(std::signbit(*zero32));
        CHECK(*zero64 == 0.0);
        CHECK(std::signbit(*zero64));
        CHECK(std::isinf(*infinity32));
        CHECK(std::signbit(*infinity32));
        CHECK(std::isinf(*infinity64));
        CHECK(!std::signbit(*infinity64));
        CHECK(std::isnan(*nan32));
        CHECK(std::isnan(*nan64));
    }
}

// The bounds check is the integer one, so the refusal is too: it names the
// field's first byte, and the f32 that would have fitted afterwards fails
// without rewriting it.
void a_truncated_f64_is_refused_at_its_first_byte() {
    const auto data = raw({0x2A, 0x3F, 0xB9, 0x99, 0x99, 0x99, 0x99, 0x99});
    reader r{data};

    CHECK(r.u8() == 0x2Au);
    CHECK(!r.f64(endian::big).has_value());
    CHECK(!r.ok());
    CHECK(r.offset() == 1);
    CHECK(r.remaining() == 0);
    CHECK(refused_with(r.refused(), 1, reason::short_input, 8, 7));

    CHECK(!r.f32(endian::big).has_value());
    CHECK(r.offset() == 1);
    CHECK(refused_with(r.refused(), 1, reason::short_input, 8, 7));
}

void an_f64_without_room_writes_nothing() {
    std::array<std::byte, 8> buffer{};
    writer w{buffer};

    CHECK(w.u8(0x2A));
    CHECK(!w.f64(0.1, endian::big));
    CHECK(!w.ok());
    CHECK(w.written() == 1);
    CHECK(buffer[1] == std::byte{0});
    CHECK(refused_with(w.refused(), 1, reason::no_room, 8, 7));
    CHECK(!w.f32(0.1f, endian::big));
    CHECK(w.written() == 1);
}

}  // namespace

int main() {
    f32_round_trips_through_its_published_bytes();
    f64_round_trips_through_its_published_bytes();
    special_values_keep_their_meaning();
    a_truncated_f64_is_refused_at_its_first_byte();
    an_f64_without_room_writes_nothing();
    return harness::report("bytespan float");
}
