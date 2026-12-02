//! Descriptions stored on an individual Enterprise 24 Deposit posting (table 3069).
//!
//! The bank posting and each detail have their own fields. A name on a detail
//! belongs to the list selected by its line role. Copying that name, document
//! number, or memo to another posting would change the Desktop GL.

use crate::JournalNameKind;
use crate::bank_field_cursor::{BankColumn, walk_bank_fields};
use crate::bank_line_index::BankLineFields;
use crate::materialized_general_journal_posting::decode_journal_text;

pub(crate) fn decode_deposit_line_details(
    bytes: &[u8],
    layout: &[BankColumn],
) -> Option<BankLineFields> {
    if bytes.get(2) != Some(&0) || layout.len() != 52 {
        return None;
    }
    let mut identities = [None; 4];
    let mut transaction_role = None;
    let mut line_role = None;
    let mut number = Some(None);
    let mut memo = Some(None);
    let tail = walk_bank_fields(bytes, 3, layout, |ordinal, field| {
        let Some(raw) = field else { return Some(()) };
        match ordinal {
            6..=9 => identities[ordinal - 6] = Some(u32::from_le_bytes(raw.try_into().ok()?)),
            19 => number = decode_journal_text(raw).map(Some),
            23 | 24 => {
                let role = Some(u16::from_le_bytes(raw.try_into().ok()?));
                if ordinal == 23 {
                    transaction_role = role;
                } else {
                    line_role = role;
                }
            }
            37 if raw.len() != 16 || !raw.iter().all(u8::is_ascii_alphanumeric) => return None,
            41 => memo = decode_journal_text(raw).map(Some),
            _ => {}
        }
        Some(())
    })?;
    if !tail.is_empty() {
        return None;
    }
    // Only role 105 (no transaction-level name) is attested for this
    // layout. List-local IDs can overlap, so a conflicting tag or second
    // typed ID cannot safely be resolved by trying a different list.
    let name = match (transaction_role, line_role, identities) {
        (Some(105), Some(105), [None, None, None, None]) => Some(None),
        (Some(105), Some(100), [Some(id), None, None, None]) if id != 0 => {
            Some(Some((JournalNameKind::Customer, id)))
        }
        (Some(105), Some(101), [None, Some(id), None, None]) if id != 0 => {
            Some(Some((JournalNameKind::Vendor, id)))
        }
        _ => None,
    };
    Some(BankLineFields { name, number, memo })
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn synthetic_deposit_line(
    target: u32,
    master: u32,
    account: u32,
    source: bool,
    party: Option<(JournalNameKind, u32)>,
    number: Option<&[u8]>,
    memo: Option<&[u8]>,
    amount: &[u8],
) -> Vec<u8> {
    let mut fields: [Option<Vec<u8>>; 52] = std::array::from_fn(|_| None);
    let mut set = |ordinal: usize, value: &[u8]| fields[ordinal - 1] = Some(value.to_vec());
    let date = crate::MaterializedPostingDate::from_ymd(2002, 3, 4).unwrap();
    set(1, &target.to_le_bytes());
    set(2, &master.to_le_bytes());
    set(3, &account.to_le_bytes());
    set(4, &date.raw_bits().to_le_bytes());
    set(5, &2u16.to_le_bytes());
    let mut role = 105u16;
    if let Some((kind, id)) = party {
        let (ordinal, name_role) = match kind {
            JournalNameKind::Customer => (6, 100),
            JournalNameKind::Vendor => (7, 101),
            JournalNameKind::Employee => (8, 102),
            JournalNameKind::Other => (9, 103),
        };
        role = name_role;
        set(ordinal, &id.to_le_bytes());
    }
    if let Some(raw) = number {
        set(19, raw);
    }
    set(22, amount);
    set(23, &105u16.to_le_bytes());
    set(24, &role.to_le_bytes());
    for ordinal in [25, 26, 27, 28, 31, 32, 33, 35, 45] {
        set(ordinal, &[u8::from(ordinal == 25 && source)]);
    }
    set(37, b"SAMPLEABM1234567");
    set(38, &[0; 8]);
    set(39, &[0; 8]);
    if let Some(raw) = memo {
        set(41, raw);
    }
    set(43, &1.0f32.to_le_bytes());
    set(44, amount);
    set(52, &u32::from(!source).to_le_bytes());

    let mut out = vec![0u8; 8];
    let mut bit = 0usize;
    for (index, value) in fields.into_iter().enumerate() {
        let ordinal = index + 1;
        if matches!(ordinal, 3..=24 | 29 | 30 | 34 | 36 | 40..=42 | 44 | 46..=52) {
            if value.is_some() {
                out[3 + bit / 8] |= 0x80 >> (bit % 8);
            }
            bit += 1;
        }
        let Some(value) = value else { continue };
        if matches!(ordinal, 19 | 37 | 41) {
            if value.len() < 128 {
                out.push(value.len() as u8);
            } else {
                out.push(0xff);
                out.extend(u16::try_from(value.len()).unwrap().to_be_bytes());
            }
        }
        out.extend(value);
    }
    let len = u16::try_from(out.len()).unwrap();
    out[..2].copy_from_slice(&len.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout() -> Vec<BankColumn> {
        include_str!("enterprise24_accounting_pipeline/bank_catalog.txt")
            .lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            .filter(|column| column[0] == "3069")
            .map(|column| {
                (
                    column[3].parse().unwrap(),
                    column[4].parse().unwrap(),
                    column[6] == "Y",
                )
            })
            .collect()
    }

    fn line(
        party: Option<(JournalNameKind, u32)>,
        num: Option<&[u8]>,
        memo: Option<&[u8]>,
    ) -> Vec<u8> {
        synthetic_deposit_line(12, 11, 7, party.is_none(), party, num, memo, &[0, 0x81])
    }

    #[test]
    fn bank_and_detail_have_their_own_names_numbers_and_memos() {
        let layout = layout();
        let bank = decode_deposit_line_details(&line(None, None, Some(b"Bank")), &layout).unwrap();
        assert_eq!(bank.name, Some(None));
        assert_eq!(bank.number, Some(None));
        assert_eq!(bank.memo, Some(Some("Bank".into())));
        for kind in [JournalNameKind::Customer, JournalNameKind::Vendor] {
            let detail = line(Some((kind, 9)), Some(b"00007-A"), Some(b"Split\n\x80"));
            let fields = decode_deposit_line_details(&detail, &layout).unwrap();
            assert_eq!(fields.name, Some(Some((kind, 9))));
            assert_eq!(fields.number, Some(Some("00007-A".into())));
            assert_eq!(fields.memo, Some(Some("Split\n€".into())));
        }
    }

    #[test]
    fn original_text_preserves_null_empty_and_long_values() {
        let layout = layout();
        for n in [0usize, 127, 128, 4096] {
            let memo = vec![b'Z'; n];
            let row = line(None, Some(b""), Some(&memo));
            let fields = decode_deposit_line_details(&row, &layout).unwrap();
            assert_eq!(fields.number, Some(Some(String::new())));
            assert_eq!(fields.memo.unwrap().unwrap().as_bytes(), memo);
        }
        assert_eq!(
            decode_deposit_line_details(&line(None, None, None), &layout)
                .unwrap()
                .memo,
            Some(None)
        );
        assert!(
            decode_deposit_line_details(&line(None, None, Some(&[b'Z'; 4097])), &layout).is_none()
        );
    }

    #[test]
    fn unsupported_fields_do_not_supply_guesses_or_erase_bounded_siblings() {
        let layout = layout();
        for kind in [JournalNameKind::Employee, JournalNameKind::Other] {
            let row = line(Some((kind, 9)), Some(b"0045"), Some(&[0x81]));
            let fields = decode_deposit_line_details(&row, &layout).unwrap();
            assert_eq!(fields.name, None);
            assert_eq!(fields.number, Some(Some("0045".into())));
            assert_eq!(fields.memo, None);
        }
        let mut row = line(
            Some((JournalNameKind::Vendor, 9)),
            Some(&[0x8d]),
            Some(b"Memo"),
        );
        let roles = row.windows(4).position(|p| p == [105, 0, 101, 0]).unwrap();
        row[roles + 2] = 100;
        let fields = decode_deposit_line_details(&row, &layout).unwrap();
        assert_eq!(fields.name, None);
        assert_eq!(fields.number, None);
        assert_eq!(fields.memo, Some(Some("Memo".into())));
    }

    #[test]
    fn malformed_layout_and_record_boundaries_are_rejected() {
        let layout = layout();
        let mut row = line(None, None, Some(b"Original"));
        assert!(decode_deposit_line_details(&row, &layout[..51]).is_none());
        let identity = row
            .windows(16)
            .position(|p| p == b"SAMPLEABM1234567")
            .unwrap();
        row[identity] = 0;
        assert!(decode_deposit_line_details(&row, &layout).is_none());
        row[identity] = b'S';
        row.push(0);
        assert!(decode_deposit_line_details(&row, &layout).is_none());
        let len = u16::try_from(row.len()).unwrap();
        row[..2].copy_from_slice(&len.to_le_bytes());
        assert!(decode_deposit_line_details(&row, &layout).is_none());
    }
}
