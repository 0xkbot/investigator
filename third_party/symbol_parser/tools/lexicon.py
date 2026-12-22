"""Export the fixed English lexicon as embedded, lossless C++ data."""

import math
import struct
import subprocess
import tempfile
from pathlib import Path


_BLOCK_SIZE = 32
_COST_BITS = 17
_MISSING_COST = (1 << _COST_BITS) - 1


def _varint(value):
    encoded = bytearray()
    while value >= 128:
        encoded.append((value & 127) | 128)
        value >>= 7
    encoded.append(value)
    return encoded


def _zigzag(value):
    if not -(1 << 63) <= value < (1 << 63):
        raise ValueError("Cost difference does not fit the signed 64-bit format")
    return value * 2 if value >= 0 else -value * 2 - 1


def _encode_costs(values):
    encoded = bytearray()
    offsets = []
    for start in range(0, len(values), _BLOCK_SIZE):
        block = values[start:start + _BLOCK_SIZE]
        offsets.append(len(encoded))
        encoded.extend(struct.pack("<Q", block[0]))
        previous_first = previous_second = 0
        for index in range(1, len(block)):
            first = block[index] - block[index - 1]
            second = first - previous_first
            third = second - previous_second
            code = first if index == 1 else _zigzag(second if index == 2 else third)
            encoded.extend(_varint(code))
            previous_first, previous_second = first, second
    if len(encoded) > 0xffffffff:
        raise ValueError("Cost data does not fit the 32-bit block offsets")
    return encoded, offsets


def _decode_costs(encoded, offsets, count):
    decoded = []

    def varint(position):
        value = shift = 0
        while True:
            byte = encoded[position]
            position += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value, position
            shift += 7

    def unzigzag(value):
        return -(value // 2) - 1 if value & 1 else value // 2

    for block_index, offset in enumerate(offsets):
        value = struct.unpack_from("<Q", encoded, offset)[0]
        decoded.append(value)
        position = offset + 8
        first = second = 0
        for index in range(1, min(_BLOCK_SIZE, count - block_index * _BLOCK_SIZE)):
            code, position = varint(position)
            if index == 1:
                first = code
            elif index == 2:
                second = unzigzag(code)
                first += second
            else:
                second += unzigzag(code)
                first += second
            value += first
            decoded.append(value)
        end = offsets[block_index + 1] if block_index + 1 < len(offsets) else len(encoded)
        if position != end:
            raise ValueError("Cost block length differs after decoding")
    return decoded


def _byte_array(name, values):
    rows = [", ".join(f"0x{value:02x}" for value in values[start:start + 24])
            for start in range(0, len(values), 24)]
    return (f"alignas(8) inline constexpr std::array<std::uint8_t, {len(values)}> {name} = {{\n"
            + "".join("    " + row + ",\n" for row in rows) + "};\n")


def export_lexicon(destination, known_words, costs, builder):
    """Build the reversed dictionary and check all attributes before writing it."""
    known = set(known_words)
    costs = {word: value for word, value in costs.items() if word.isascii() and word.isalpha()}
    words = sorted(known | costs.keys())
    if not words or not costs:
        raise ValueError("The fixed lexicon must contain words and segmentation costs")
    if any(not word.isascii() or not word.isalpha() or not word.islower() for word in words):
        raise ValueError("Lexicon keys must be lowercase ASCII words")
    if any(not math.isfinite(value) or value <= 0 for value in costs.values()):
        raise ValueError("Segmentation costs must be positive finite binary64 values")

    with tempfile.TemporaryDirectory(prefix="symbol-parser-lexicon-") as temporary:
        root = Path(temporary)
        source, dictionary, identifiers = root / "words.txt", root / "dictionary.bin", root / "ids.tsv"
        with source.open("w", encoding="ascii", newline="\n") as output:
            output.write("\n".join(words) + "\n")
        subprocess.run([str(Path(builder).resolve()), str(source), str(dictionary), str(identifiers)], check=True)
        trie = dictionary.read_bytes()
        ids = dict((word, int(index)) for word, index in
                   (line.split("\t") for line in identifiers.read_text(encoding="ascii").splitlines()))
    if ids.keys() != set(words) or set(ids.values()) != set(range(len(words))):
        raise ValueError("Dictionary IDs are not a permutation of the complete word set")

    original = {word: struct.unpack("<Q", struct.pack("<d", value))[0] for word, value in costs.items()}
    values = sorted(set(original.values()))
    if len(values) > _MISSING_COST:
        raise ValueError("Cost ordinals exceed the 17-bit format with its missing-cost sentinel")
    ordinal = {bits: index for index, bits in enumerate(values)}
    known_bits = bytearray((len(words) + 7) // 8)
    cost_ids = bytearray((len(words) * _COST_BITS + 7) // 8)
    for word in words:
        index = ids[word]
        if word in known:
            known_bits[index // 8] |= 1 << (index % 8)
        code = ordinal[original[word]] if word in original else _MISSING_COST
        bit = index * _COST_BITS
        offset, shift = divmod(bit, 8)
        packed = code << shift
        for byte in range(4):
            if offset + byte < len(cost_ids):
                cost_ids[offset + byte] |= (packed >> (byte * 8)) & 255

    deltas, offsets = _encode_costs(values)
    decoded = _decode_costs(deltas, offsets, len(values))
    if decoded != values:
        raise ValueError("Cost encoding did not preserve every original binary64 bit pattern")
    for word in words:
        index = ids[word]
        if bool(known_bits[index // 8] & (1 << (index % 8))) != (word in known):
            raise ValueError("Common-word membership differs after encoding")
        offset, shift = divmod(index * _COST_BITS, 8)
        code = (int.from_bytes(cost_ids[offset:offset + 4], "little") >> shift) & _MISSING_COST
        if word in original:
            if code == _MISSING_COST or decoded[code] != original[word]:
                raise ValueError("A word's original cost differs after encoding")
        elif code != _MISSING_COST:
            raise ValueError("A common-only word acquired a segmentation cost")

    text = "// Generated by tools/import_knowledge.py; do not edit the fixed lexicon.\n"
    text += _byte_array("lexicon_trie", trie)
    text += _byte_array("lexicon_known", known_bits)
    text += _byte_array("lexicon_cost_ids", cost_ids)
    text += _byte_array("lexicon_cost_deltas", deltas)
    text += f"inline constexpr std::array<std::uint32_t, {len(offsets)}> lexicon_cost_offsets = {{\n"
    text += "".join("    " + ", ".join(map(str, offsets[start:start + 12])) + ",\n"
                    for start in range(0, len(offsets), 12)) + "};\n"
    for name, value in (("word_count", len(words)), ("cost_count", len(values)),
                        ("max_word_length", max(map(len, costs))), ("cost_block_size", _BLOCK_SIZE),
                        ("cost_id_bits", _COST_BITS)):
        text += f"inline constexpr std::size_t lexicon_{name} = {value};\n"
    with (Path(destination) / "lexicon.inc").open("w", encoding="ascii", newline="\n") as output:
        output.write(text)
