//! Physical evidence for an unpriced memo at the end of a materialized Bill.
//! The caller must independently establish the table, current header and
//! complete chain of posting lines before omitting this row from the ledger.

use crate::MaterializedPostingDate;
use crate::bill_line_details::{is_bill_decimal, walk_bill_fields};
use crate::materialized_general_journal_posting::decode_journal_text;

pub(crate) fn is_terminal_bill_memo(bytes: &[u8], line_order: u32) -> bool {
    if line_order == 0 || bytes.get(2..5) != Some(&[0x40, 0x02, 0x64]) {
        return false;
    }
    walk_bill_fields(bytes, |ordinal, value| match ordinal {
        // Account, item, and all DECIMAL columns must be physically NULL.
        // An encoded zero amount or quantity is a different kind of row.
        column if matches!(column, 3 | 6) || is_bill_decimal(column) => value.is_none(),
        1 | 2 | 8 | 14 => value.is_some_and(|v| v != [0; 4]),
        4 => value
            .and_then(|v| v.try_into().ok())
            .is_some_and(|v| MaterializedPostingDate::from_disk_bytes(v).is_ok()),
        5 => value == Some(&9u16.to_le_bytes()),
        11 => value.is_none() || value == Some(&[0; 4]),
        26..=28 => value == Some(&[0]), // non-source, posting, non-memorized
        33 | 34 => value == Some(&[1]), // A/P split
        62 => value
            .and_then(decode_journal_text)
            .is_some_and(|text| !text.trim().is_empty()),
        76 => value
            .and_then(|v| v.try_into().ok())
            .map(f32::from_le_bytes)
            .is_some_and(|rate| rate.is_finite() && rate > 0.0),
        85 => value == Some(&line_order.to_le_bytes()),
        _ => true,
    })
    .is_some()
}

#[cfg(test)]
pub(crate) fn synthetic_terminal_bill_memo(overrides: &[(u8, Option<&[u8]>)]) -> Vec<u8> {
    let date = MaterializedPostingDate::from_ymd(2002, 3, 4)
        .unwrap()
        .raw_bits()
        .to_le_bytes();
    let mut record = vec![0; 12];
    record[2..4].copy_from_slice(&[0x40, 2]);
    record[11] = 1;
    let mut nullable_bit = 0;
    for ordinal in 1..=86 {
        let default: Option<&[u8]> = match ordinal {
            1 => Some(&303u32.to_le_bytes()),
            2 => Some(&300u32.to_le_bytes()),
            4 => Some(&date),
            5 => Some(&9u16.to_le_bytes()),
            8 => Some(&17u32.to_le_bytes()),
            11 => Some(&[0; 4]),
            14 => Some(&11u32.to_le_bytes()),
            33 | 34 => Some(&[1]),
            26..=32 | 35 | 36 | 38 | 43 | 44 | 53 | 54 | 72 | 78 => Some(&[0]),
            59 => Some(b"SAMPLEABM1234567"),
            60 | 61 => Some(&[0; 8]),
            62 => Some(b"Sample note"),
            76 => Some(&1.0f32.to_le_bytes()),
            85 => Some(&2u32.to_le_bytes()),
            _ => None,
        };
        let value = overrides
            .iter()
            .find(|(id, _)| *id == ordinal)
            .map_or(default, |(_, v)| *v);
        if crate::bill_line_details::nullable(ordinal) {
            if value.is_some() {
                record[4 + nullable_bit / 8] |= 0x80 >> (nullable_bit % 8);
            }
            nullable_bit += 1;
        }
        if let Some(field) = value {
            if matches!(ordinal, 15 | 22 | 23 | 56..=59 | 62) {
                if field.len() < 128 {
                    record.push(field.len() as u8);
                } else {
                    record.push(0xff);
                    record.extend(u16::try_from(field.len()).unwrap().to_be_bytes());
                }
            }
            record.extend(field);
        }
    }
    record.extend([0, 0, 0x81]);
    let len = u16::try_from(record.len()).unwrap();
    record[..2].copy_from_slice(&len.to_le_bytes());
    record
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpriced_terminal_requires_inline_text_and_the_full_row() {
        let long = vec![b'a'; 4096];
        for memo in [&b"Sample\r\nwith \x80"[..], long.as_slice()] {
            let row = synthetic_terminal_bill_memo(&[(11, None), (62, Some(memo))]);
            assert!(is_terminal_bill_memo(&row, 2));
        }
        for memo in [
            None,
            Some(&b""[..]),
            Some(&b" \n\t"[..]),
            Some(&b"text\0"[..]),
        ] {
            let row = synthetic_terminal_bill_memo(&[(62, memo)]);
            assert!(!is_terminal_bill_memo(&row, 2));
        }
        let row = synthetic_terminal_bill_memo(&[]);
        assert!(is_terminal_bill_memo(&row, 2));
        assert!(!is_terminal_bill_memo(&row, 3));
        for stop in 0..row.len() {
            let mut truncated = row[..stop].to_vec();
            if stop >= 2 {
                truncated[..2].copy_from_slice(&u16::try_from(stop).unwrap().to_le_bytes());
            }
            assert!(!is_terminal_bill_memo(&truncated, 2));
        }
        let mut wrong_trailer = row;
        *wrong_trailer.last_mut().unwrap() = 0;
        assert!(!is_terminal_bill_memo(&wrong_trailer, 2));
    }

    #[test]
    fn every_present_numeric_account_or_item_disqualifies_the_line() {
        for ordinal in [
            25, 41, 47, 48, 49, 50, 51, 52, 63, 64, 65, 66, 69, 70, 71, 77, 79, 80, 81, 82, 83,
        ] {
            for token in [&[0, 0x81][..], &[1, 0xbf, 7][..]] {
                let row = synthetic_terminal_bill_memo(&[(ordinal, Some(token))]);
                assert!(!is_terminal_bill_memo(&row, 2), "ordinal {ordinal}");
            }
        }
        for ordinal in [3, 6] {
            for reference in [0u32, 99] {
                let row =
                    synthetic_terminal_bill_memo(&[(ordinal, Some(&reference.to_le_bytes()))]);
                assert!(!is_terminal_bill_memo(&row, 2));
            }
        }
    }

    #[test]
    fn wrong_role_links_order_and_invalid_typed_fields_do_not_match() {
        for (ordinal, field) in [
            (1, Some(&[0; 4][..])),
            (2, Some(&[0; 4][..])),
            (4, Some(&1u32.to_le_bytes()[..])),
            (5, Some(&12u16.to_le_bytes()[..])),
            (8, Some(&[0; 4][..])),
            (11, Some(&1u32.to_le_bytes()[..])),
            (14, None),
            (26, Some(&[1][..])),
            (27, Some(&[1][..])),
            (28, Some(&[1][..])),
            (33, Some(&[0][..])),
            (34, Some(&[0][..])),
            (59, Some(&b"BAD"[..])),
            (72, Some(&[5][..])),
            (76, Some(&f32::NAN.to_le_bytes()[..])),
            (85, None),
        ] {
            let row = synthetic_terminal_bill_memo(&[(ordinal, field)]);
            assert!(!is_terminal_bill_memo(&row, 2), "ordinal {ordinal}");
        }
    }
}
