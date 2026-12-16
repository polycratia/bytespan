// The edge cases and failure modes of the parts added most recently: the
// constexpr reader, canonical varints, length slots, and the byte-by-byte
// assembly that replaced the memcpy. Kept in its own translation unit so the
// behaviour tests stay readable one file at a time.
#include "bytespan/bytespan.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <vector>

#include "harness.hpp"

using namespace bytespan;

// Constant evaluation is where core-language undefined behaviour cannot be
// reached: a read past the end of the span makes this block fail to compile,
// on every compiler, with or without sanitizers.
namespace compile_time {

constexpr bool a_varint_past_sixty_four_bits_is_overflow() {
    constexpr std::array<std::byte, 10> input{
        std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF},
        std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF}, std::byte{0x02}};
    reader r{input};

    if (r.varint_u64().has_value()) return false;
    if (r.ok() || r.offset() != 0) return false;

    const auto why = r.refused();
    return why.has_value() && why->offset == 0 && why->why == reason::overflow &&
           why->wanted == 0 && why->available == 10;
}

// The bytes are assembled in the order that was asked for, so the same input
// read at the same odd offset gives both values, whatever the host does.
constexpr bool an_integer_is_assembled_in_the_order_that_was_asked_for() {
    constexpr std::array<std::byte, 9> input{
        std::byte{0xAA}, std::byte{0x01}, std::byte{0x02}, std::byte{0x03}, std::byte{0x04},
        std::byte{0x05}, std::byte{0x06}, std::byte{0x07}, std::byte{0x08}};

    reader big{input};
    if (big.u8() != 0xAAu) return false;
    if (big.u64(endian::big) != 0x0102030405060708ull) return false;
    if (!big.expect_end()) return false;

    reader little{input};
    if (!little.skip(1)) return false;
    if (little.u64(endian::little) != 0x0807060504030201ull) return false;
    return little.expect_end() && little.ok();
}

constexpr bool bytes_hands_back_the_span_it_consumed() {
    constexpr std::array<std::byte, 4> input{std::byte{0x0A}, std::byte{0x0B},
                                             std::byte{0x0C}, std::byte{0x0D}};
    reader r{input};

    if (!r.skip(1)) return false;
    const auto part = r.bytes(2);
    if (!part.has_value() || part->size() != 2) return false;
    if ((*part)[0] != std::byte{0x0B} || (*part)[1] != std::byte{0x0C}) return false;
    if (r.offset() != 3 || r.remaining() != 1) return false;

    if (r.bytes(2).has_value()) return false;
    const auto why = r.refused();
    return why.has_value() && why->offset == 3 && why->why == reason::short_input &&
           why->wanted == 2 && why->available == 1;
}

constexpr bool the_first_refusal_survives_the_calls_after_it() {
    constexpr std::array<std::byte, 3> input{std::byte{0x01}, std::byte{0x02},
                                             std::byte{0x03}};
    reader r{input};

    if (r.u8() != 0x01u) return false;
    if (r.u32(endian::big).has_value()) return false;
    if (r.u8().has_value()) return false;
    if (r.varint_u64().has_value()) return false;
    if (r.expect_end()) return false;
    if (r.offset() != 1 || r.remaining() != 0) return false;

    const auto why = r.refused();
    return why.has_value() && why->offset == 1 && why->why == reason::short_input &&
           why->wanted == 4 && why->available == 2;
}

static_assert(a_varint_past_sixty_four_bits_is_overflow());
static_assert(an_integer_is_assembled_in_the_order_that_was_asked_for());
static_assert(bytes_hands_back_the_span_it_consumed());
static_assert(the_first_refusal_survives_the_calls_after_it());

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

// Integers are assembled from their bytes rather than copied in, so a field
// starting at an odd offset is read like any other; the writer's store does
// copy, so the same offsets are written back and read again under the
// sanitizers.
void integers_read_and_write_at_an_odd_offset() {
    const auto data = raw({0xAA, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08});

    reader big{data};
    CHECK(big.u8() == 0xAAu);
    CHECK(big.u64(endian::big) == 0x0102030405060708ull);
    CHECK(big.expect_end());

    reader little{data};
    CHECK(little.skip(1));
    CHECK(little.u64(endian::little) == 0x0807060504030201ull);
    CHECK(little.expect_end());

    reader halves{data};
    CHECK(halves.skip(1));
    CHECK(halves.u16(endian::big) == 0x0102u);
    CHECK(halves.u16(endian::little) == 0x0403u);
    CHECK(halves.u32(endian::little) == 0x08070605u);
    CHECK(halves.expect_end());

    std::array<std::byte, 16> buffer{};
    writer w{buffer};
    CHECK(w.u8(0xAA));
    CHECK(w.u64(0x0102030405060708ull, endian::big));
    CHECK(w.u16(0x0A0B, endian::little));
    CHECK(w.written() == 11);

    reader back{w.view()};
    CHECK(back.u8() == 0xAAu);
    CHECK(back.u64(endian::big) == 0x0102030405060708ull);
    CHECK(back.u16(endian::little) == 0x0A0Bu);
    CHECK(back.expect_end());
}

// A refusal reports the prefix width added to the declared length, and that
// sum is itself a place a number can wrap: on a size_t too narrow to hold it
// the figure saturates rather than coming out small and reassuring.
void an_enormous_length_prefix_reports_its_field_without_wrapping() {
    const auto data = raw({0xFF, 0xFF, 0xFF, 0xFF, 0x01});
    reader r{data};

    const std::uint64_t field = 4ull + 0xFFFFFFFFull;
    const std::size_t wanted = field <= std::numeric_limits<std::size_t>::max()
                                   ? static_cast<std::size_t>(field)
                                   : std::numeric_limits<std::size_t>::max();

    CHECK(!r.length_prefixed_u32(endian::big).has_value());
    CHECK(refused_with(r.refused(), 0, reason::short_input, wanted, 5));
}

// Padding is refused at the group that pads, wherever it falls — including the
// tenth, where a zero group is below the overflow threshold and so is padding
// rather than a value too large.
void varint_padding_is_refused_wherever_the_padding_group_falls() {
    const auto late = raw({0xFF, 0x80, 0x00});
    reader third{late};
    CHECK(!third.varint_u64().has_value());
    CHECK(third.offset() == 0);
    CHECK(refused_with(third.refused(), 0, reason::non_canonical, 0, 3));

    const auto padded_tenth =
        raw({0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00});
    reader tenth{padded_tenth};
    CHECK(!tenth.varint_u64().has_value());
    CHECK(tenth.offset() == 0);
    CHECK(refused_with(tenth.refused(), 0, reason::non_canonical, 0, 10));
}

// The tenth group is the boundary: 0x01 is the top bit of the largest value
// there is, and anything above it — a value, a continuation, or both — is the
// same refusal.
void the_tenth_group_divides_the_largest_varint_from_overflow() {
    const auto largest =
        raw({0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01});
    reader r{largest};
    CHECK(r.varint_u64() == UINT64_MAX);
    CHECK(r.expect_end());
    CHECK(r.ok());

    const auto continuing =
        raw({0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x81});
    reader more{continuing};
    CHECK(!more.varint_u64().has_value());
    CHECK(more.offset() == 0);
    CHECK(refused_with(more.refused(), 0, reason::overflow, 0, 10));
}

// A varint has no known length, so neither size is a byte count of the field:
// it wanted one group more than it had seen.
void a_varint_cut_off_mid_value_wants_one_group_more() {
    const auto two_groups = raw({0xFF, 0xFF});
    reader r{two_groups};
    CHECK(!r.varint_u64().has_value());
    CHECK(r.offset() == 0);
    CHECK(r.remaining() == 0);
    CHECK(refused_with(r.refused(), 0, reason::short_input, 3, 2));

    const auto nine = raw({0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF});
    reader almost{nine};
    CHECK(!almost.varint_u64().has_value());
    CHECK(refused_with(almost.refused(), 0, reason::short_input, 10, 9));
}

// With neither the room nor a prefix wide enough, the count is the refusal
// worth reporting: a bigger buffer would not have made the record writable.
void a_payload_too_long_is_refused_as_such_even_without_the_room() {
    std::array<std::byte, 4> buffer{};
    const std::vector<std::byte> payload(70000, std::byte{0xAB});

    writer w{buffer};
    CHECK(!w.length_prefixed_u16(payload, endian::big));
    CHECK(!w.ok());
    CHECK(w.written() == 0);
    CHECK(refused_with(w.refused(), 0, reason::too_long, 70000, 0xFFFF));
}

// Prefix and body are reserved against the room left rather than added
// together, so the boundary is where that arithmetic would be wrong by one.
void a_length_prefixed_write_fits_room_that_is_exactly_enough() {
    const auto payload = raw({0xAA, 0xBB, 0xCC});
    std::array<std::byte, 5> buffer{};

    writer w{buffer};
    CHECK(w.length_prefixed_u16(payload, endian::big));
    CHECK(w.ok());
    CHECK(w.remaining() == 0);
    CHECK(w.written() == 5);

    const auto expected = raw({0x00, 0x03, 0xAA, 0xBB, 0xCC});
    CHECK(std::equal(w.view().begin(), w.view().end(), expected.begin()));

    reader r{w.view()};
    const auto body = r.length_prefixed_u16(endian::big);
    CHECK(body.has_value());
    CHECK(body->size() == 3);
    CHECK(r.expect_end());
}

// A payload of nothing is still a field: the count goes in, no bytes follow,
// and the reader hands back an empty span rather than refusing.
void an_empty_payload_writes_just_its_count() {
    std::array<std::byte, 8> source{};
    std::array<std::byte, 2> buffer{};

    writer w{buffer};
    CHECK(w.length_prefixed_u16(std::span(source).first(0), endian::big));
    CHECK(w.ok());
    CHECK(w.written() == 2);
    CHECK(buffer[0] == std::byte{0x00});
    CHECK(buffer[1] == std::byte{0x00});

    reader r{w.view()};
    const auto body = r.length_prefixed_u16(endian::big);
    CHECK(body.has_value());
    CHECK(body->empty());
    CHECK(r.expect_end());
}

// A default-constructed span carries no bytes and no pointer: data() is null.
// memmove is undefined on a null pointer even for a count of zero — UBSan
// calls it a nonnull-attribute violation — so a write of nothing has to be a
// write of nothing, whatever room is left, including none at all. The writer
// is still consulted first, so a poisoned one refuses it like any other call.
void writing_an_empty_span_reaches_no_pointer() {
    const std::span<const std::byte> nothing;
    CHECK(nothing.data() == nullptr);

    std::array<std::byte, 4> buffer{};
    buffer.fill(std::byte{0xFF});

    writer room{buffer};
    CHECK(room.u8(0xAA));
    CHECK(room.bytes(nothing));
    CHECK(room.ok());
    CHECK(room.written() == 1);
    CHECK(buffer[1] == std::byte{0xFF});

    // Full: nothing was wanted, so there was room for it.
    writer full{std::span(buffer).first(1)};
    CHECK(full.u8(0xBB));
    CHECK(full.remaining() == 0);
    CHECK(full.bytes(nothing));
    CHECK(full.ok());
    CHECK(full.written() == 1);

    // Over an empty buffer both pointers are null and neither is reached.
    const std::span<std::byte> no_buffer;
    writer empty{no_buffer};
    CHECK(empty.bytes(nothing));
    CHECK(empty.ok());
    CHECK(empty.written() == 0);
    CHECK(empty.view().empty());

    // Poisoned: the refusal comes from take(), as it does for any other write.
    writer poisoned{std::span(buffer).first(1)};
    CHECK(!poisoned.u16(0x0102, endian::big));
    CHECK(!poisoned.bytes(nothing));
    CHECK(poisoned.written() == 0);
    CHECK(refused_with(poisoned.refused(), 0, reason::no_room, 2, 1));

    // And the prefixed form, which writes the count and then that same
    // nothing, still gets a field the reader reads back as empty.
    std::array<std::byte, 2> counted{};
    counted.fill(std::byte{0xFF});
    writer prefixed{counted};
    CHECK(prefixed.length_prefixed_u16(nothing, endian::big));
    CHECK(prefixed.ok());
    CHECK(prefixed.written() == 2);

    reader r{prefixed.view()};
    const auto body = r.length_prefixed_u16(endian::big);
    CHECK(body.has_value());
    CHECK(body->empty());
    CHECK(r.expect_end());
}

// The source may lie ahead of the cursor rather than behind it — a caller
// moving a region of its own buffer backwards — which is the other half of the
// overlap memcpy leaves undefined, so it has to come out right under ASan too.
void the_writer_copies_a_source_that_lies_ahead_of_the_cursor() {
    std::array<std::byte, 8> buffer{};
    for (std::size_t i = 0; i < buffer.size(); ++i) {
        buffer[i] = static_cast<std::byte>(i + 1);
    }

    writer w{buffer};
    CHECK(w.bytes(std::span(buffer).subspan(2, 4)));
    CHECK(w.ok());
    CHECK(w.written() == 4);

    const auto expected = raw({3, 4, 5, 6, 5, 6, 7, 8});
    CHECK(std::equal(buffer.begin(), buffer.end(), expected.begin()));
}

// Slots need not nest: a block closed before the next one opens leaves no slot
// innermost, and the one that follows starts the chain over.
void slots_opened_in_sequence_each_close_on_their_own() {
    std::array<std::byte, 32> buffer{};
    writer w{buffer};

    const auto first = w.open_u16();
    CHECK(first.has_value());
    CHECK(w.u8(0xAA));
    CHECK(w.close(*first, endian::big));

    const auto payload = raw({0xBB, 0xCC});
    const auto second = w.open_u16();
    CHECK(second.has_value());
    CHECK(w.bytes(payload));
    CHECK(w.close(*second, endian::big));
    CHECK(w.ok());
    CHECK(w.written() == 7);

    const auto expected = raw({0x00, 0x01, 0xAA, 0x00, 0x02, 0xBB, 0xCC});
    CHECK(std::equal(w.view().begin(), w.view().end(), expected.begin()));

    reader r{w.view()};
    const auto one = r.length_prefixed_u16(endian::big);
    const auto two = r.length_prefixed_u16(endian::big);
    CHECK(one.has_value());
    CHECK(two.has_value());
    CHECK(one->size() == 1);
    CHECK(two->size() == 2);
    CHECK(r.expect_end());

    // Both are spent, and with no slot open neither can be closed again.
    CHECK(!w.close(*first, endian::big));
    CHECK(refused_with(w.refused(), 7, reason::bad_slot, 0, 0));
}

// A block can be empty, and the count that says so is written rather than left
// as the zeros it happens to agree with.
void a_slot_closed_with_no_body_counts_zero() {
    std::array<std::byte, 8> buffer{};
    buffer.fill(std::byte{0xFF});

    writer w{buffer};
    const auto slot = w.open_u16();
    CHECK(slot.has_value());
    CHECK(w.close(*slot, endian::big));
    CHECK(w.ok());
    CHECK(w.written() == 2);

    const auto expected = raw({0x00, 0x00});
    CHECK(std::equal(w.view().begin(), w.view().end(), expected.begin()));

    reader r{w.view()};
    const auto body = r.length_prefixed_u16(endian::big);
    CHECK(body.has_value());
    CHECK(body->empty());
    CHECK(r.expect_end());
}

// Two writers over one buffer share the data pointer, so that check cannot
// tell them apart; the innermost offset can, and the writer that opened the
// slot is still the only one that can spend it.
void a_slot_cannot_be_closed_by_another_writer_over_the_same_buffer() {
    std::array<std::byte, 16> buffer{};
    writer a{buffer};
    writer b{buffer};

    const auto slot = a.open_u16();
    CHECK(slot.has_value());
    CHECK(b.u8(0x01));

    CHECK(!b.close(*slot, endian::big));
    CHECK(!b.ok());
    CHECK(refused_with(b.refused(), 1, reason::bad_slot, 0, 0));

    CHECK(a.ok());
    CHECK(a.close(*slot, endian::big));
    CHECK(a.written() == 2);
    CHECK(buffer[0] == std::byte{0x00});
    CHECK(buffer[1] == std::byte{0x00});
}

// Each slot carries its own parent, so depth is not fixed and widths need not
// match: a u32 block over a u16 block over a u16 block, none of them starting
// at offset zero, is three locals and nothing else. Each count covers the
// bytes after its own field, which is exactly what the reader reads back.
void slots_nest_to_any_depth_and_mix_widths() {
    const auto payload = raw({0xAA, 0xBB});
    std::array<std::byte, 64> buffer{};
    writer w{buffer};

    CHECK(w.u8(0x01));
    const auto outer = w.open_u32();
    CHECK(outer.has_value());
    CHECK(w.u8(0x02));
    const auto middle = w.open_u16();
    CHECK(middle.has_value());
    const auto inner = w.open_u16();
    CHECK(inner.has_value());
    CHECK(w.bytes(payload));
    CHECK(w.close(*inner, endian::big));
    CHECK(w.close(*middle, endian::big));
    CHECK(w.close(*outer, endian::big));
    CHECK(w.ok());
    CHECK(w.written() == 12);

    const auto expected = raw({0x01, 0x00, 0x00, 0x00, 0x07, 0x02, 0x00, 0x04, 0x00, 0x02,
                               0xAA, 0xBB});
    CHECK(std::equal(w.view().begin(), w.view().end(), expected.begin()));

    reader r{w.view()};
    CHECK(r.u8() == 0x01u);
    const auto block = r.length_prefixed_u32(endian::big);
    CHECK(block.has_value());
    CHECK(block->size() == 7);
    CHECK(r.expect_end());

    reader level_two{*block};
    CHECK(level_two.u8() == 0x02u);
    const auto counted = level_two.length_prefixed_u16(endian::big);
    CHECK(counted.has_value());
    CHECK(counted->size() == 4);
    CHECK(level_two.expect_end());

    reader level_three{*counted};
    const auto body = level_three.length_prefixed_u16(endian::big);
    CHECK(body.has_value());
    CHECK(body->size() == 2);
    CHECK(std::equal(body->begin(), body->end(), payload.begin()));
    CHECK(level_three.expect_end());
}

// A close hands the innermost place back to the slot's parent, so a block can
// hold a run of sibling blocks: the second opens inside the outer one, and the
// outer still closes over both.
void a_closed_slot_hands_the_innermost_place_back_to_its_parent() {
    std::array<std::byte, 32> buffer{};
    writer w{buffer};

    const auto outer = w.open_u16();
    CHECK(outer.has_value());
    const auto first = w.open_u16();
    CHECK(first.has_value());
    CHECK(w.u8(0xAA));
    CHECK(w.close(*first, endian::big));
    const auto second = w.open_u16();
    CHECK(second.has_value());
    CHECK(w.u8(0xBB));
    CHECK(w.close(*second, endian::big));
    CHECK(w.close(*outer, endian::big));
    CHECK(w.ok());
    CHECK(w.written() == 8);

    const auto expected = raw({0x00, 0x06, 0x00, 0x01, 0xAA, 0x00, 0x01, 0xBB});
    CHECK(std::equal(w.view().begin(), w.view().end(), expected.begin()));

    reader r{w.view()};
    const auto block = r.length_prefixed_u16(endian::big);
    CHECK(block.has_value());
    CHECK(block->size() == 6);
    CHECK(r.expect_end());

    reader siblings{*block};
    const auto one = siblings.length_prefixed_u16(endian::big);
    const auto two = siblings.length_prefixed_u16(endian::big);
    CHECK(one.has_value());
    CHECK(two.has_value());
    CHECK(one->size() == 1);
    CHECK(two->size() == 1);
    CHECK((*one)[0] == std::byte{0xAA});
    CHECK((*two)[0] == std::byte{0xBB});
    CHECK(siblings.expect_end());
}

// And it hands it back only until the next open: a sibling that is still open
// makes the outer block out of order again, however many closes came before.
void an_outer_slot_cannot_close_over_a_sibling_that_is_still_open() {
    std::array<std::byte, 32> buffer{};
    writer w{buffer};

    const auto outer = w.open_u16();
    CHECK(outer.has_value());
    const auto first = w.open_u16();
    CHECK(first.has_value());
    CHECK(w.close(*first, endian::big));

    const auto second = w.open_u16();
    CHECK(second.has_value());
    CHECK(w.u8(0xAA));

    CHECK(!w.close(*outer, endian::big));
    CHECK(!w.ok());
    CHECK(refused_with(w.refused(), 7, reason::bad_slot, 0, 0));
}

// close() consults the writer before the slot, so a writer poisoned by an
// overrun keeps the refusal that explains the record rather than reporting the
// close as a bad slot — and the field keeps the zeros open reserved.
void a_poisoned_writer_refuses_a_close_without_rewriting_its_refusal() {
    std::array<std::byte, 4> buffer{};
    buffer.fill(std::byte{0xFF});

    writer w{buffer};
    const auto slot = w.open_u16();
    CHECK(slot.has_value());
    CHECK(!w.u32(0x01020304, endian::big));
    CHECK(refused_with(w.refused(), 2, reason::no_room, 4, 2));

    CHECK(!w.close(*slot, endian::big));
    CHECK(!w.ok());
    CHECK(refused_with(w.refused(), 2, reason::no_room, 4, 2));
    CHECK(w.written() == 2);
    CHECK(buffer[0] == std::byte{0x00});
    CHECK(buffer[1] == std::byte{0x00});
}

// The limit a close checks is the field's own width, so a body a u16 could not
// count is an ordinary block behind a u32 field.
void a_u32_slot_counts_a_body_too_long_for_a_u16() {
    std::vector<std::byte> buffer(70010);
    const std::vector<std::byte> body(70000, std::byte{0xAB});

    writer w{buffer};
    const auto slot = w.open_u32();
    CHECK(slot.has_value());
    CHECK(w.bytes(body));
    CHECK(w.close(*slot, endian::big));
    CHECK(w.ok());
    CHECK(w.written() == 70004);

    CHECK(buffer[0] == std::byte{0x00});
    CHECK(buffer[1] == std::byte{0x01});
    CHECK(buffer[2] == std::byte{0x11});
    CHECK(buffer[3] == std::byte{0x70});

    reader r{w.view()};
    const auto read_back = r.length_prefixed_u32(endian::big);
    CHECK(read_back.has_value());
    CHECK(read_back->size() == 70000);
    CHECK(r.expect_end());
}

}  // namespace

int main() {
    integers_read_and_write_at_an_odd_offset();
    an_enormous_length_prefix_reports_its_field_without_wrapping();
    varint_padding_is_refused_wherever_the_padding_group_falls();
    the_tenth_group_divides_the_largest_varint_from_overflow();
    a_varint_cut_off_mid_value_wants_one_group_more();
    a_payload_too_long_is_refused_as_such_even_without_the_room();
    a_length_prefixed_write_fits_room_that_is_exactly_enough();
    an_empty_payload_writes_just_its_count();
    writing_an_empty_span_reaches_no_pointer();
    the_writer_copies_a_source_that_lies_ahead_of_the_cursor();
    slots_opened_in_sequence_each_close_on_their_own();
    a_slot_closed_with_no_body_counts_zero();
    a_slot_cannot_be_closed_by_another_writer_over_the_same_buffer();
    slots_nest_to_any_depth_and_mix_widths();
    a_closed_slot_hands_the_innermost_place_back_to_its_parent();
    an_outer_slot_cannot_close_over_a_sibling_that_is_still_open();
    a_poisoned_writer_refuses_a_close_without_rewriting_its_refusal();
    a_u32_slot_counts_a_body_too_long_for_a_u16();
    return harness::report("bytespan edges");
}
