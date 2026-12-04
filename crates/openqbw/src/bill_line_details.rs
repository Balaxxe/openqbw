//! Inline memo of a materialized Enterprise 24 bill or vendor-credit posting.
//!
//! Ordinals refer to the attested table-3042 catalog. The eight-byte presence
//! map covers only nullable columns. Earlier optional strings and numbers make
//! the memo position vary even for lines of the same transaction.

use crate::MaterializedBillPostingRow;
use crate::materialized_general_journal_posting::{decode_journal_text, take_journal_text};

pub(super) fn nullable(ordinal: u8) -> bool {
    matches!(ordinal, 3..=25 | 37 | 39..=42 | 45..=52 | 55..=58 | 62..=71 | 73..=75 | 77 | 79..=86)
}

pub(super) fn is_bill_decimal(ordinal: u8) -> bool {
    matches!(ordinal, 25 | 41 | 47..=52 | 63..=66 | 69..=71 | 77 | 79..=83)
}

fn take_field<'a>(ordinal: u8, cursor: &mut &'a [u8]) -> Option<&'a [u8]> {
    let width = match ordinal {
        15 | 59 => return take_journal_text(cursor, 17),
        22 | 23 => return take_journal_text(cursor, 21),
        56 => return take_journal_text(cursor, 32),
        57 => return take_journal_text(cursor, 10),
        58 => return take_journal_text(cursor, 26),
        62 => return take_journal_text(cursor, 4096),
        5 | 37 | 39 | 40 | 42 | 55 => 2,
        26..=36 | 38 | 43 | 44 | 53 | 54 | 72 | 78 => {
            let field = cursor.split_off(..1)?;
            return matches!(field, [0 | 1]).then_some(field);
        }
        column if is_bill_decimal(column) => {
            // Skip the bounded base-100 field. Quantity and percentage
            // columns are not currency amounts.
            let digits = usize::from(*cursor.first()?);
            let token = cursor.split_off(..2 + digits)?;
            return (token[2..].iter().all(|&digit| digit <= 99)
                && (digits != 0 || token[1] == 0x81))
                .then_some(token);
        }
        60 | 61 => 8,
        1..=4 | 6..=14 | 16..=21 | 24 | 45 | 46 | 67 | 68 | 73..=76 | 84..=86 => 4,
        _ => return None,
    };
    cursor.split_off(..width)
}

/// Visit every catalog column, including SQL NULLs. The mandatory identity
/// and trailing envelope verify alignment on both sides of the memo.
pub(super) fn walk_bill_fields<'a>(
    bytes: &'a [u8],
    mut accept: impl FnMut(u8, Option<&'a [u8]>) -> bool,
) -> Option<()> {
    if usize::from(u16::from_le_bytes(bytes.get(..2)?.try_into().ok()?)) != bytes.len() {
        return None;
    }
    let map = bytes.get(4..12)?;
    let mut bit = 0usize;
    let mut cursor = bytes.get(12..)?;
    for ordinal in 1..=86 {
        if nullable(ordinal) {
            let present = map[bit / 8] & (0x80 >> (bit % 8)) != 0;
            bit += 1;
            if !present {
                if !accept(ordinal, None) {
                    return None;
                }
                continue;
            }
        }
        let field = take_field(ordinal, &mut cursor)?;
        if ordinal == 59 && (field.len() != 16 || !field.iter().all(u8::is_ascii_alphanumeric)) {
            return None;
        }
        if !accept(ordinal, Some(field)) {
            return None;
        }
    }
    (cursor == [0, 0, 0x81]).then_some(())
}

/// Outer None means unsupported or malformed. Some(None) means a verified
/// SQL NULL, eligible for Desktop's transaction-header memo fallback. A
/// present literal string, even an empty one, remains distinct from SQL NULL.
pub(crate) fn decode_bill_line_memo(bytes: &[u8]) -> Option<Option<String>> {
    MaterializedBillPostingRow::parse(bytes)
        .ok()?
        .transaction_kind()?;
    let mut memo = None;
    walk_bill_fields(bytes, |ordinal, field| {
        if ordinal == 62 {
            memo = field;
        }
        true
    })?;
    match memo {
        Some(raw) => decode_journal_text(raw).map(Some),
        None => Some(None),
    }
}

#[cfg(test)]
pub(crate) fn synthetic_bill_line_with_memo(memo: Option<&[u8]>) -> Vec<u8> {
    synthetic_bill_line(memo, &[1, 0xbf, 7])
}

#[cfg(test)]
pub(crate) fn synthetic_bill_line(memo: Option<&[u8]>, amount: &[u8]) -> Vec<u8> {
    let mut row = vec![0; 12];
    row[2..4].copy_from_slice(&[0x40, 2]);
    row[11] = 1;
    let mut bit = 0usize;
    for ordinal in 1..=86 {
        if nullable(ordinal) {
            let present = matches!(ordinal, 3..=5 | 8 | 25 | 63 | 64 | 77 | 85)
                || (ordinal == 62 && memo.is_some());
            if present {
                row[4 + bit / 8] |= 0x80 >> (bit % 8);
            }
            bit += 1;
            if !present {
                continue;
            }
        }
        match ordinal {
            1 => row.extend(201u32.to_le_bytes()),
            2 => row.extend(200u32.to_le_bytes()),
            3 => row.extend(12u32.to_le_bytes()),
            4 => row.extend(
                crate::MaterializedPostingDate::from_ymd(2002, 3, 4)
                    .unwrap()
                    .raw_bits()
                    .to_le_bytes(),
            ),
            5 => row.extend(9u16.to_le_bytes()),
            8 => row.extend(18u32.to_le_bytes()),
            25 | 63 | 64 | 77 => row.extend_from_slice(amount),
            26..=36 | 38 | 43 | 44 | 53 | 54 | 72 | 78 => row.push(u8::from(ordinal == 34)),
            59 => {
                row.push(16);
                row.extend_from_slice(b"SAMPLEABM1234567");
            }
            60 | 61 => row.extend([0; 8]),
            62 => {
                let value = memo.unwrap();
                if value.len() < 128 {
                    row.push(value.len() as u8);
                } else {
                    row.push(0xff);
                    row.extend(u16::try_from(value.len()).unwrap().to_be_bytes());
                }
                row.extend_from_slice(value);
            }
            76 => row.extend(1.0f32.to_le_bytes()),
            85 => row.extend(1u32.to_le_bytes()),
            _ => unreachable!(),
        }
    }
    row.extend([0, 0, 0x81]);
    let len = u16::try_from(row.len()).unwrap();
    row[..2].copy_from_slice(&len.to_le_bytes());
    row
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bill_and_credit_decode_short_long_null_and_literal_empty_line_memos() {
        let long = vec![b'A'; 222];
        for memo in [
            None,
            Some(&b""[..]),
            Some(&b"SAMPLE \"split\"\nwith punctuation"[..]),
            Some(&long[..127]),
            Some(&long[..128]),
            Some(&long[..]),
        ] {
            for (view, amount) in [(9u16, &[1, 0xbf, 7][..]), (12, &[0, 0x81][..])] {
                let mut row = synthetic_bill_line(memo, amount);
                row[28..30].copy_from_slice(&view.to_le_bytes());
                let expected = memo.map(|m| std::str::from_utf8(m).unwrap().to_owned());
                assert_eq!(decode_bill_line_memo(&row), Some(expected));
            }
        }
        let row = synthetic_bill_line_with_memo(Some(b"SAMPLE \x80"));
        assert_eq!(decode_bill_line_memo(&row), Some(Some("SAMPLE €".into())));
    }

    #[test]
    fn line_memo_requires_bounded_fields_before_and_after_text() {
        let mut row = synthetic_bill_line_with_memo(Some(b"SAMPLE raw text"));
        let label = row.windows(6).position(|s| s == b"SAMPLE").unwrap();
        row[label - 1] = 18;
        assert_eq!(decode_bill_line_memo(&row), None);

        let mut row = synthetic_bill_line_with_memo(Some(&[0x81]));
        assert_eq!(decode_bill_line_memo(&row), None);
        row[4] = 0x64;
        assert_eq!(decode_bill_line_memo(&row), None);

        let mut row = synthetic_bill_line_with_memo(Some(&[b'X'; 128]));
        let text = row
            .windows(4)
            .position(|s| s == [0xff, 0, 128, b'X'])
            .unwrap();
        row[text + 1] = 0x20;
        assert_eq!(decode_bill_line_memo(&row), None);

        let mut row = synthetic_bill_line_with_memo(Some(b"SAMPLE memo"));
        let anchor = row.len() - 8;
        // The amount and terminal suffix remain valid, but the following
        // mandatory is_gain_loss_target_bool is no longer canonical.
        row[anchor] = 2;
        assert!(MaterializedBillPostingRow::parse(&row).is_ok());
        assert_eq!(decode_bill_line_memo(&row), None);
    }

    #[test]
    fn line_memo_honors_the_catalog_width_and_rejects_unproven_overflow() {
        let longest = vec![b'Y'; 4096];
        let row = synthetic_bill_line_with_memo(Some(&longest));
        assert_eq!(
            decode_bill_line_memo(&row).unwrap().unwrap().as_bytes(),
            longest
        );
        let oversized = vec![b'Z'; 4097];
        assert_eq!(
            decode_bill_line_memo(&synthetic_bill_line_with_memo(Some(&oversized))),
            None
        );
        let mut row = synthetic_bill_line_with_memo(Some(&[b'X'; 128]));
        let at = row
            .windows(4)
            .position(|v| v == [0xff, 0, 128, b'X'])
            .unwrap();
        row[at] = 0xfe;
        assert_eq!(decode_bill_line_memo(&row), None);
    }
}
