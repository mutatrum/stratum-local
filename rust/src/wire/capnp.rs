// Copyright (c) 2026 The Stratum Local Authors
// SPDX-License-Identifier: BSD-2-Clause OR CC0-1.0

//! Minimal single-segment unpacked Cap'n Proto reader and writer.
//!
//! Every pointer dereference validates type, element size, signed word
//! offset, and payload length against the frame's segment word count
//! before slicing, preventing out-of-bounds reads on untrusted input.

/// Cap'n Proto word size in bytes.
pub const WORD_BYTES: usize = 8;

/// Protocol-wide maximum frame payload length (1 MiB, Section 1.1).
pub const MAX_FRAME_SIZE: usize = 1_048_576;

/// Pointer kind tags (low 2 bits of a 64-bit Cap'n Proto pointer).
const PTR_KIND_STRUCT: u64 = 0;
const PTR_KIND_LIST: u64 = 1;

/// List element size tag for 1-byte lists (`Data` and `Text`).
const LIST_ELEM_BYTE: u64 = 2;

/// Resolved Cap'n Proto struct body location within a single-segment buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StructRef {
    /// Word index of the first data word (relative to the start of the frame).
    pub data_word: usize,
    /// Number of 64-bit data words in the struct.
    pub data_words: usize,
    /// Word index of the first pointer word.
    pub ptr_word: usize,
    /// Number of 64-bit pointer words in the struct.
    #[allow(dead_code)]
    pub ptr_words: usize,
}

/// Read a little-endian `u64` at word index `word_idx` from a byte slice.
#[must_use]
pub(crate) fn read_word(buf: &[u8], word_idx: usize) -> Option<u64> {
    let start = word_idx.checked_mul(WORD_BYTES)?;
    let bytes: [u8; 8] = buf.get(start..start.checked_add(WORD_BYTES)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

/// Write a little-endian `u64` at word index `word_idx` into a byte slice.
pub(crate) fn write_word(buf: &mut [u8], word_idx: usize, value: u64) -> Option<()> {
    let start = word_idx.checked_mul(WORD_BYTES)?;
    let slot = buf.get_mut(start..start.checked_add(WORD_BYTES)?)?;
    slot.copy_from_slice(&value.to_le_bytes());
    Some(())
}

/// Validate the 8-byte single-segment stream header at Word 0 and return the
/// total number of 64-bit words in `payload` (including Word 0).
#[must_use]
pub(crate) fn parse_single_segment_header(payload: &[u8]) -> Option<usize> {
    if payload.len() < 3 * WORD_BYTES
        || payload.len() > MAX_FRAME_SIZE
        || !payload.len().is_multiple_of(WORD_BYTES)
    {
        return None;
    }
    let seg_count_minus_one = u32::from_le_bytes(payload.get(0..4)?.try_into().ok()?);
    if seg_count_minus_one != 0 {
        return None;
    }
    let seg0_words =
        usize::try_from(u32::from_le_bytes(payload.get(4..8)?.try_into().ok()?)).ok()?;
    let total_words = seg0_words.checked_add(1)?;
    (total_words.checked_mul(WORD_BYTES)? == payload.len()).then_some(total_words)
}

/// Decode a 30-bit signed word offset from bits 2..32 of a Cap'n Proto pointer.
fn decode_signed_offset(ptr: u64) -> i32 {
    let raw = ((ptr >> 2) & 0x3FFF_FFFF) as u32;
    // Sign-extend bit 29 into bits 30..31.
    if (raw & 0x2000_0000) != 0 {
        (raw | 0xC000_0000).cast_signed()
    } else {
        raw.cast_signed()
    }
}

/// Compute `ptr_word_idx + 1 + offset` with overflow and bounds checking.
fn resolve_target_word(ptr_word_idx: usize, offset: i32, total_words: usize) -> Option<usize> {
    let base = i64::try_from(ptr_word_idx.checked_add(1)?).ok()?;
    let target = base.checked_add(i64::from(offset))?;
    let target = usize::try_from(target).ok()?;
    // Target must remain inside Segment 0 (word index >= 1) and within total_words.
    (target >= 1 && target <= total_words).then_some(target)
}

/// Resolve a struct pointer at `ptr_word_idx`, requiring at least
/// `min_data_words` and `min_ptr_words`.
#[must_use]
pub(crate) fn resolve_struct(
    payload: &[u8],
    total_words: usize,
    ptr_word_idx: usize,
    min_data_words: usize,
    min_ptr_words: usize,
) -> Option<StructRef> {
    let ptr = read_word(payload, ptr_word_idx)?;
    if ptr == 0 || (ptr & 0b11) != PTR_KIND_STRUCT {
        return None;
    }
    let offset = decode_signed_offset(ptr);
    let data_words = ((ptr >> 32) & 0xFFFF) as usize;
    let ptr_words = ((ptr >> 48) & 0xFFFF) as usize;
    if data_words < min_data_words || ptr_words < min_ptr_words {
        return None;
    }

    let data_word = resolve_target_word(ptr_word_idx, offset, total_words)?;
    let ptr_word = data_word.checked_add(data_words)?;
    let end_word = ptr_word.checked_add(ptr_words)?;
    if end_word > total_words {
        return None;
    }

    Some(StructRef {
        data_word,
        data_words,
        ptr_word,
        ptr_words,
    })
}

/// Borrow the data section of a resolved struct as a byte slice.
#[must_use]
pub(crate) fn struct_data(payload: &[u8], s: StructRef) -> Option<&[u8]> {
    let start = s.data_word.checked_mul(WORD_BYTES)?;
    let len = s.data_words.checked_mul(WORD_BYTES)?;
    payload.get(start..start.checked_add(len)?)
}

/// Resolve a 1-byte list (`Data`) pointer at `ptr_word_idx`, returning the
/// borrowed byte slice together with its target word index in Segment 0 (or `0`
/// for null pointers).
///
/// A null pointer (`0`) returns `Some((&[], 0))` per Section 1.1.
#[must_use]
pub(crate) fn resolve_data_with_word(
    payload: &[u8],
    total_words: usize,
    ptr_word_idx: usize,
) -> Option<(&[u8], usize)> {
    let ptr = read_word(payload, ptr_word_idx)?;
    if ptr == 0 {
        return Some((&[], 0));
    }
    if (ptr & 0b11) != PTR_KIND_LIST {
        return None;
    }
    let elem_size = (ptr >> 32) & 0b111;
    if elem_size != LIST_ELEM_BYTE {
        return None;
    }
    let byte_len = usize::try_from(ptr >> 35).ok()?;
    let offset = decode_signed_offset(ptr);
    let target_word = resolve_target_word(ptr_word_idx, offset, total_words)?;
    let words_needed = byte_len.div_ceil(WORD_BYTES);
    if target_word.checked_add(words_needed)? > total_words {
        return None;
    }
    let start = target_word.checked_mul(WORD_BYTES)?;
    let slice = payload.get(start..start.checked_add(byte_len)?)?;
    Some((slice, target_word))
}

/// Resolve a 1-byte list (`Data`) pointer at `ptr_word_idx`.
///
/// A null pointer (`0`) returns `Some(&[])` per Section 1.1.
#[must_use]
pub(crate) fn resolve_data(
    payload: &[u8],
    total_words: usize,
    ptr_word_idx: usize,
) -> Option<&[u8]> {
    resolve_data_with_word(payload, total_words, ptr_word_idx).map(|(slice, _)| slice)
}

/// Resolve a Cap'n Proto `Text` pointer at `ptr_word_idx` (NUL-terminated
/// 1-byte list), validating UTF-8.
///
/// Null pointers and empty lists return `Some("")`.
#[must_use]
pub(crate) fn resolve_text(
    payload: &[u8],
    total_words: usize,
    ptr_word_idx: usize,
) -> Option<&str> {
    let raw = resolve_data(payload, total_words, ptr_word_idx)?;
    if raw.is_empty() {
        return Some("");
    }
    let (&last, body) = raw.split_last()?;
    if last != 0 {
        return None;
    }
    core::str::from_utf8(body).ok()
}

/// Encode a Cap'n Proto struct pointer.
#[must_use]
pub(crate) const fn make_struct_pointer(
    offset_words: i32,
    data_words: u16,
    ptr_words: u16,
) -> u64 {
    let off = (offset_words.cast_unsigned() & 0x3FFF_FFFF) as u64;
    PTR_KIND_STRUCT
        | (off << 2)
        | ((data_words as u64) << 32)
        | ((ptr_words as u64) << 48)
}

/// Encode a Cap'n Proto 1-byte list pointer (`Data` or `Text`).
#[must_use]
pub(crate) const fn make_byte_list_pointer(offset_words: i32, byte_len: u32) -> u64 {
    let off = (offset_words.cast_unsigned() & 0x3FFF_FFFF) as u64;
    PTR_KIND_LIST | (off << 2) | (LIST_ELEM_BYTE << 32) | ((byte_len as u64) << 35)
}

/// Read a little-endian `u16` at byte offset `off` inside `data`.
#[must_use]
pub(crate) fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        data.get(off..off.checked_add(2)?)?.try_into().ok()?,
    ))
}

/// Read a little-endian `u32` at byte offset `off` inside `data`.
#[must_use]
pub(crate) fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(off..off.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// Read a little-endian `u64` at byte offset `off` inside `data`.
#[must_use]
pub(crate) fn read_u64_le(data: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        data.get(off..off.checked_add(8)?)?.try_into().ok()?,
    ))
}

/// Write a `Data` blob at `next_word`, returning the new `next_word` and
/// patching the list pointer at `ptr_word_idx`.
///
/// Empty slices write a null pointer (`0`) and allocate zero words.
pub(crate) fn write_data_blob(
    payload: &mut [u8],
    ptr_word_idx: usize,
    next_word: usize,
    data: &[u8],
) -> Option<usize> {
    if data.is_empty() {
        write_word(payload, ptr_word_idx, 0)?;
        return Some(next_word);
    }
    let words = data.len().div_ceil(WORD_BYTES);
    let end_word = next_word.checked_add(words)?;
    let start_byte = next_word.checked_mul(WORD_BYTES)?;
    let end_byte = end_word.checked_mul(WORD_BYTES)?;
    let dest = payload.get_mut(start_byte..end_byte)?;
    dest.fill(0);
    dest[..data.len()].copy_from_slice(data);

    let offset = i32::try_from(next_word.checked_sub(ptr_word_idx.checked_add(1)?)?).ok()?;
    let byte_len = u32::try_from(data.len()).ok()?;
    write_word(
        payload,
        ptr_word_idx,
        make_byte_list_pointer(offset, byte_len),
    )?;
    Some(end_word)
}

/// Write a NUL-terminated `Text` blob at `next_word`, returning the new
/// `next_word` and patching the list pointer at `ptr_word_idx`.
///
/// Empty strings write a null pointer (`0`) and allocate zero words.
pub(crate) fn write_text_blob(
    payload: &mut [u8],
    ptr_word_idx: usize,
    next_word: usize,
    text: &str,
) -> Option<usize> {
    if text.is_empty() {
        write_word(payload, ptr_word_idx, 0)?;
        return Some(next_word);
    }
    let bytes = text.as_bytes();
    let total_len = bytes.len().checked_add(1)?; // trailing NUL
    let words = total_len.div_ceil(WORD_BYTES);
    let end_word = next_word.checked_add(words)?;
    let start_byte = next_word.checked_mul(WORD_BYTES)?;
    let end_byte = end_word.checked_mul(WORD_BYTES)?;
    let dest = payload.get_mut(start_byte..end_byte)?;
    dest.fill(0);
    dest[..bytes.len()].copy_from_slice(bytes);

    let offset = i32::try_from(next_word.checked_sub(ptr_word_idx.checked_add(1)?)?).ok()?;
    let byte_len = u32::try_from(total_len).ok()?;
    write_word(
        payload,
        ptr_word_idx,
        make_byte_list_pointer(offset, byte_len),
    )?;
    Some(end_word)
}
