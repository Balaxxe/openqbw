//! Descriptive fields of a current-layout Enterprise 24 journal detail record.
//!
//! This is called only after the financial classifier has accepted the record
//! as a posting or a canonical-zero posting. The seven-byte presence map is
//! MSB-first and advances only for nullable columns. In particular the memo
//! follows variable-length, sometimes absent, amounts, with no fixed offset.

use crate::JournalNameKind;

pub(crate) struct GeneralJournalLineDetails {
    pub(crate) master_record_number: u32,
    pub(crate) date_raw: u32,
    pub(crate) document_number: Option<String>,
    pub(crate) memo: Option<String>,
    pub(crate) name_reference: Option<(JournalNameKind, u32)>,
    pub(crate) document_number_unavailable: bool,
    pub(crate) memo_unavailable: bool,
    pub(crate) name_unavailable: bool,
}

/// Decode the legacy Windows text encoding without trimming or replacing bytes.
/// Tabs and line breaks in free text survive CSV, JSON and SQLite export.
pub(crate) fn decode_journal_text(bytes: &[u8]) -> Option<String> {
    const C1: [char; 32] = [
        '€', '\0', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\0', 'Ž', '\0', '\0',
        '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\0', 'ž', 'Ÿ',
    ];
    bytes
        .iter()
        .map(|&byte| match byte {
            b'\t' | b'\r' | b'\n' | 0x20..=0x7e | 0xa0..=0xff => Some(char::from(byte)),
            0x80..=0x9f => {
                let ch = C1[usize::from(byte - 0x80)];
                (ch != '\0').then_some(ch)
            }
            _ => None,
        })
        .collect()
}

// SYSCOLUMN ordinals for the attested journal line table.
fn nullable(ordinal: u8) -> bool {
    matches!(ordinal, 3..=19 | 22..=26 | 28..=29 | 40..=48 | 52..=58 | 60 | 62..=67)
}

struct Fields<'a> {
    map: &'a [u8],
    bit: usize,
    rest: &'a [u8],
}

/// Consume one physically bounded, counted string. Long fields use an FF
/// escape and a big-endian length. Invalid or noncanonical framing leaves
/// the caller's cursor untouched.
pub(crate) fn take_journal_text<'a>(cursor: &mut &'a [u8], max: usize) -> Option<&'a [u8]> {
    let (first, rest) = cursor.split_first()?;
    let (len, payload) = match *first {
        short @ 0..=127 => (usize::from(short), rest),
        0xff => {
            let (len, payload) = rest.split_at_checked(2)?;
            let len = usize::from(u16::from_be_bytes(len.try_into().ok()?));
            if len < 128 {
                return None;
            }
            (len, payload)
        }
        _ => return None,
    };
    if len > max {
        return None;
    }
    let (text, remainder) = payload.split_at_checked(len)?;
    *cursor = remainder;
    Some(text)
}

impl<'a> Fields<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (field, rest) = self.rest.split_at_checked(count)?;
        self.rest = rest;
        Some(field)
    }

    // Outer None means invalid framing; inner None is a genuine SQL NULL.
    fn next(&mut self, ordinal: u8) -> Option<Option<&'a [u8]>> {
        if nullable(ordinal) {
            let present = self.map.get(self.bit / 8)? & (0x80 >> (self.bit % 8)) != 0;
            self.bit += 1;
            if !present {
                return Some(None);
            }
        }
        let bytes = match ordinal {
            22 | 23 => take_journal_text(&mut self.rest, 21)?,
            49 => {
                let id = take_journal_text(&mut self.rest, 17)?;
                if id.len() != 16 || !id.iter().all(u8::is_ascii_alphanumeric) {
                    return None;
                }
                id
            }
            53 => take_journal_text(&mut self.rest, 4096)?,
            5 | 25 | 26 | 28 | 29 | 40 => self.take(2)?,
            20 | 21 | 27 | 30..=39 | 61 => {
                let flag = self.take(1)?;
                if flag[0] > 1 {
                    return None;
                }
                flag
            }
            41..=47 | 60 | 62..=67 => {
                let digits = usize::from(*self.rest.first()?);
                self.take(2 + digits)?
            }
            50 | 51 => self.take(8)?,
            1..=19 | 24 | 48 | 52 | 54..=59 => self.take(4)?,
            _ => return None,
        };
        Some(Some(bytes))
    }
}

pub(crate) fn decode_general_journal_line_details(
    bytes: &[u8],
) -> Option<GeneralJournalLineDetails> {
    super::validate_production_header(bytes).ok()?;
    let mut fields = Fields {
        map: bytes.get(4..11)?,
        bit: 0,
        rest: bytes.get(11..)?,
    };
    let mut details = GeneralJournalLineDetails {
        master_record_number: 0,
        date_raw: 0,
        document_number: None,
        memo: None,
        name_reference: None,
        document_number_unavailable: false,
        memo_unavailable: false,
        name_unavailable: false,
    };
    let mut roles = [None; 2];
    for ordinal in 1..=52 {
        let Some(field) = fields.next(ordinal)? else {
            continue;
        };
        match ordinal {
            2 => details.master_record_number = u32::from_le_bytes(field.try_into().ok()?),
            4 => details.date_raw = u32::from_le_bytes(field.try_into().ok()?),
            7..=10 => {
                let id = u32::from_le_bytes(field.try_into().ok()?);
                let kind = match ordinal {
                    7 => JournalNameKind::Customer,
                    8 => JournalNameKind::Vendor,
                    9 => JournalNameKind::Employee,
                    _ => JournalNameKind::Other,
                };
                if id == 0 || details.name_reference.replace((kind, id)).is_some() {
                    details.name_unavailable = true;
                }
            }
            22 => {
                details.document_number = decode_journal_text(field);
                details.document_number_unavailable = details.document_number.is_none();
            }
            25 | 26 => {
                roles[usize::from(ordinal - 25)] = Some(u16::from_le_bytes(field.try_into().ok()?))
            }
            _ => {}
        }
    }
    // Name roles on either the transaction or its line may identify the
    // counterparty; the other is often explicitly "no name" (105).
    let identified = roles.into_iter().flatten().filter(|&value| value != 105);
    let expected_role = match details.name_reference {
        Some((JournalNameKind::Customer, _)) => Some(100),
        Some((JournalNameKind::Vendor, _)) => Some(101),
        Some(_) => {
            details.name_unavailable = true;
            None
        }
        None => None,
    };
    let mut seen = false;
    for role in identified {
        seen = true;
        if Some(role) != expected_role {
            details.name_unavailable = true;
        }
    }
    if seen != expected_role.is_some() {
        details.name_unavailable = true;
    }
    if details.name_unavailable {
        details.name_reference = None;
    }

    // Keep the independently established document and name if optional memo
    // text or its envelope cannot be proved. Never publish a guessed prefix.
    let memo = (|| {
        let memo = fields.next(53)?;
        for ordinal in 54..=67 {
            fields.next(ordinal)?;
        }
        // The current line envelope ends with one zero byte and a four-byte
        // line-order trailer; its contents are not part of the memo.
        if !matches!(fields.rest, [0, _, _, _, _]) {
            return None;
        }
        match memo {
            Some(raw) => decode_journal_text(raw).map(Some),
            None => Some(None),
        }
    })();
    match memo {
        Some(text) => details.memo = text,
        None => details.memo_unavailable = true,
    }
    Some(details)
}

// Synthetic record builder uses independent fixed field order and bitmap bytes.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn synthetic_journal_detail_line(
    target: u32,
    master: u32,
    account: u32,
    date_raw: u32,
    document_number: Option<&[u8]>,
    memo: Option<&[u8]>,
    vendor: Option<u32>,
    amount: &[u8],
) -> Vec<u8> {
    fn put_text(out: &mut Vec<u8>, text: &[u8]) {
        if text.len() <= 127 {
            out.push(text.len() as u8);
        } else {
            out.push(0xff);
            out.extend_from_slice(&(text.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(text);
    }
    let mut data = vec![0, 0, 0x40, 0x01, 0xe0, 0x93, 0xff, 0xc0, 0x60, 0x80, 0x20];
    if vendor.is_some() {
        data[4] |= 0x04;
    }
    if document_number.is_none() {
        data[6] &= !0x40;
    }
    if memo.is_none() {
        data[8] &= !0x20;
    }
    for id in [target, master, account, date_raw] {
        data.extend_from_slice(&id.to_le_bytes());
    }
    data.extend_from_slice(&8_u16.to_le_bytes());
    if let Some(id) = vendor {
        data.extend_from_slice(&id.to_le_bytes());
    }
    data.extend_from_slice(&[0; 5 * 4]); // Next, sibling, write count and timestamps.
    data.extend_from_slice(&[0, 0]); // Posting and memorized flags.
    if let Some(doc) = document_number {
        put_text(&mut data, doc);
    }
    put_text(&mut data, b"00000000000000000001");
    data.extend_from_slice(&1_u32.to_le_bytes());
    data.extend_from_slice(&(if vendor.is_some() { 101_u16 } else { 105 }).to_le_bytes());
    data.extend_from_slice(&105_u16.to_le_bytes());
    data.extend_from_slice(&[0; 17]); // Split, reimbursed, cleared, booleans and company-paid type.
    data.extend_from_slice(amount);
    put_text(&mut data, b"0000000000000001");
    data.extend_from_slice(&[0; 20]); // Two database timestamps and company.
    if let Some(text) = memo {
        put_text(&mut data, text);
    }
    data.extend_from_slice(&1_f32.to_le_bytes());
    data.extend_from_slice(amount);
    data.extend_from_slice(&[0; 6]); // gain/loss boolean and trailer
    let len = u16::try_from(data.len()).unwrap();
    data[..2].copy_from_slice(&len.to_le_bytes());
    data
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MaterializedPostingDate;

    fn sample(doc: Option<&[u8]>, memo: Option<&[u8]>, vendor: Option<u32>) -> Vec<u8> {
        let date = MaterializedPostingDate::from_ymd(2001, 2, 3).unwrap();
        synthetic_journal_detail_line(81, 79, 12, date.raw_bits(), doc, memo, vendor, &[0, 0x81])
    }

    #[test]
    fn decodes_line_text_and_role_without_scanning_other_text() {
        let mut memo = vec![b'x'; 180];
        memo.extend_from_slice(b",\tquoted \"text\"\r\ncaf\xe9");
        for len in [0, 1, 127, 128, memo.len()] {
            let bytes = sample(Some(b"00A"), Some(&memo[..len]), Some(21));
            let line = decode_general_journal_line_details(&bytes).unwrap();
            assert_eq!(line.master_record_number, 79);
            assert_eq!(line.document_number.as_deref(), Some("00A"));
            assert_eq!(
                line.memo,
                Some(memo[..len].iter().map(|&b| char::from(b)).collect())
            );
            assert!(matches!(
                line.name_reference,
                Some((JournalNameKind::Vendor, 21))
            ));
            assert!(
                !line.name_unavailable
                    && !line.memo_unavailable
                    && !line.document_number_unavailable
            );
        }
        let missing = decode_general_journal_line_details(&sample(None, None, None)).unwrap();
        assert!(
            missing.document_number.is_none()
                && missing.memo.is_none()
                && missing.name_reference.is_none()
        );
        assert!(
            !missing.memo_unavailable
                && !missing.name_unavailable
                && !missing.document_number_unavailable
        );
        let empty =
            decode_general_journal_line_details(&sample(Some(b""), Some(b""), None)).unwrap();
        assert_eq!(empty.document_number.as_deref(), Some(""));
        assert_eq!(empty.memo.as_deref(), Some(""));
    }

    #[test]
    fn damaged_memo_does_not_invent_text_or_discard_independent_prefix_fields() {
        let mut bytes = sample(Some(b"01"), Some(b"sample-memo"), None);
        let at = bytes.windows(11).position(|b| b == b"sample-memo").unwrap();
        bytes[at - 1] = 127;
        let line = decode_general_journal_line_details(&bytes).unwrap();
        assert_eq!(line.document_number.as_deref(), Some("01"));
        assert!(line.memo.is_none() && line.memo_unavailable);
        let mut bad_trailer = sample(Some(b"02"), Some(b"memo"), None);
        bad_trailer.push(1);
        let size = bad_trailer.len() as u16;
        bad_trailer[..2].copy_from_slice(&size.to_le_bytes());
        let line = decode_general_journal_line_details(&bad_trailer).unwrap();
        assert!(line.memo.is_none() && line.memo_unavailable);
        assert!(decode_journal_text(b"bad\x81").is_none());
        assert_eq!(
            decode_journal_text(b"\x93sample\x94").as_deref(),
            Some("“sample”")
        );
    }

    #[test]
    fn conflicting_name_discriminators_leave_other_text_usable() {
        let mut bytes = sample(Some(b"01"), Some(b"sample"), Some(21));
        let roles = bytes
            .windows(4)
            .position(|b| b == [101, 0, 105, 0])
            .unwrap();
        bytes[roles + 2] = 100;
        let line = decode_general_journal_line_details(&bytes).unwrap();
        assert!(line.name_reference.is_none() && line.name_unavailable);
        assert_eq!(line.memo.as_deref(), Some("sample"));
    }
}
