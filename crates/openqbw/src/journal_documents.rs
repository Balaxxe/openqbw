//! Same-snapshot header text for General Journal lines that omit their own field.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use crate::{
    ENTERPRISE24_R21_SCHEMA_MANIFEST, Enterprise24AccountingTable, EnterpriseTableStoreScan,
    MaterializedPostingDate, MaterializedSysTableCollection, SysColumn,
    enterprise24_r21_schema_fingerprint,
    materialized_general_journal_posting::{decode_journal_text, take_journal_text},
};

/// A reference is eligible for fallback only with a unique posting header
/// from the same transaction and business date.
#[derive(Debug, Default)]
pub struct GeneralJournalHeaderIndex {
    by_master: BTreeMap<u32, Option<Header>>,
}

#[derive(Debug)]
struct Header {
    master: u32,
    date: u32,
    number: HeaderText,
    memo: HeaderText,
    posting: bool,
}

#[derive(Debug, Default)]
enum HeaderText {
    #[default]
    Absent,
    Value(String),
    UnsupportedEncoding,
}

impl HeaderText {
    fn decode(field: &[u8]) -> Self {
        decode_journal_text(field).map_or(Self::UnsupportedEncoding, Self::Value)
    }

    fn value(&self) -> Option<Option<&str>> {
        match self {
            Self::Absent => Some(None),
            Self::Value(text) => Some(Some(text)),
            Self::UnsupportedEncoding => None,
        }
    }
}

impl GeneralJournalHeaderIndex {
    /// Reads the manifest-attested header table from the same accounting scan.
    /// Incomplete coverage or a conflicting materialization leaves the index empty.
    pub fn from_scan(
        scan: &EnterpriseTableStoreScan,
        tables: &MaterializedSysTableCollection,
        columns: &[SysColumn],
    ) -> Self {
        let table = Enterprise24AccountingTable::GeneralJournalHeader.id();
        let Some(expected) = tables.table(table) else {
            return Self::default();
        };
        let Some(shape) = ENTERPRISE24_R21_SCHEMA_MANIFEST
            .iter()
            .find(|entry| entry.table_id == table)
        else {
            return Self::default();
        };
        let mut layout: Vec<_> = columns.iter().filter(|c| c.table_id == table).collect();
        layout.sort_unstable_by_key(|c| c.column_id);
        if tables.require_unambiguous_tables(&[table]).is_err()
            || layout.len() != shape.column_count as usize
            || enterprise24_r21_schema_fingerprint(&layout) != shape.canonical_fingerprint
        {
            return Self::default();
        }
        let layout: Vec<_> = layout
            .into_iter()
            .map(|c| (c.domain_id, c.width as usize, c.nulls == b'Y'))
            .collect();
        let mut index = Self::default();
        let mut count = 0;
        let mut complete = true;
        let agreed = scan.visit_consensus_records(table, |bytes| {
            if let Some(header) = parse_header(bytes, &layout) {
                count += 1;
                index.insert(header);
            } else {
                complete = false;
            }
        });
        if agreed && complete && count == expected.row_count {
            index
        } else {
            Self::default()
        }
    }

    fn insert(&mut self, header: Header) {
        match self.by_master.entry(header.master) {
            Entry::Vacant(entry) => {
                entry.insert(Some(header));
            }
            Entry::Occupied(mut entry) => {
                entry.insert(None);
            }
        }
    }

    fn header(&self, master: u32, date_raw: u32) -> Option<&Header> {
        let header = self.by_master.get(&master)?.as_ref()?;
        (header.posting && header.date == date_raw).then_some(header)
    }

    /// Returns an attested header document number. Outer `None` indicates
    /// unavailable evidence; `Some(None)` indicates a verified blank.
    pub fn document_number(&self, master: u32, date_raw: u32) -> Option<Option<&str>> {
        self.header(master, date_raw)?.number.value()
    }

    /// Returns an attested header memo. Outer `None` indicates unavailable
    /// evidence; `Some(None)` indicates a verified blank.
    pub fn memo(&self, master: u32, date_raw: u32) -> Option<Option<&str>> {
        self.header(master, date_raw)?.memo.value()
    }
}

/// Catalog ordinals 1 and 2 are the transaction master and the header's target.
/// Nullable columns are selected by the three-byte MSB-first presence map.
/// Walking through the mandatory QB identity and trailing byte also checks
/// that optional fields before the text did not shift its position.
fn parse_header(input: &[u8], layout: &[(u16, usize, bool)]) -> Option<Header> {
    let prefix = input.get(..7)?;
    if usize::from(u16::from_le_bytes([prefix[0], prefix[1]])) != input.len()
        || prefix[2..4] != [0x40, 0x01]
        || prefix[6] & 0x7f != 0
    {
        return None;
    }
    let mut cursor = &input[7..];
    let mut bit = 0;
    let mut master = None;
    let mut date = None;
    let mut number = HeaderText::Absent;
    let mut memo = HeaderText::Absent;
    let mut posting = true;
    for (i, &(domain, width, nullable)) in layout.iter().enumerate() {
        if nullable {
            let present = prefix.get(4 + bit / 8)? & (0x80 >> (bit % 8)) != 0;
            bit += 1;
            if !present {
                continue;
            }
        }
        let field = match domain {
            9 => take_journal_text(&mut cursor, width)?,
            1 | 2 | 4 | 6 | 13 | 24 => {
                let bytes = cursor.split_off(..width)?;
                if domain == 24 && !matches!(bytes, [0 | 1]) {
                    return None;
                }
                bytes
            }
            _ => return None,
        };
        match i + 1 {
            1 => master = Some(u32::from_le_bytes(field.try_into().ok()?)),
            3 => date = Some(u32::from_le_bytes(field.try_into().ok()?)),
            8 | 9 => posting &= field == [0],
            17 => number = HeaderText::decode(field),
            19 if field.len() != 16 || !field.iter().all(u8::is_ascii_alphanumeric) => return None,
            24 => memo = HeaderText::decode(field),
            _ => {}
        }
    }
    let master = master.filter(|&id| id != 0)?;
    let date = date?;
    MaterializedPostingDate::from_raw_bits(date).ok()?;
    (cursor == [0]).then_some(Header {
        master,
        date,
        number,
        memo,
        posting,
    })
}

#[cfg(test)]
pub(crate) fn synthetic_header_text(
    master: u32,
    date_raw: u32,
    number: Option<&str>,
    memo: Option<&str>,
) -> GeneralJournalHeaderIndex {
    let mut index = GeneralJournalHeaderIndex::default();
    index.insert(Header {
        master,
        date: date_raw,
        number: number.map_or(HeaderText::Absent, |s| HeaderText::Value(s.to_owned())),
        memo: memo.map_or(HeaderText::Absent, |s| HeaderText::Value(s.to_owned())),
        posting: true,
    });
    index
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn layout() -> Vec<(u16, usize, bool)> {
        (1..=32)
            .map(|ordinal| {
                let nullable = matches!(ordinal,3..=7|10..=14|16..=18|23..=24|28..=29);
                let (domain, width) = match ordinal {
                    3 => (6, 4),
                    8 | 9 | 15 | 20 | 25 | 27 | 31 | 32 => (24, 1),
                    16 | 26 => (1, 2),
                    17 | 18 => (9, 21),
                    19 => (9, 17),
                    21 | 22 => (13, 8),
                    24 => (9, 4096),
                    30 => (4, 4),
                    _ => (2, 4),
                };
                (domain, width, nullable)
            })
            .collect()
    }

    pub(crate) fn sample(number: Option<&[u8]>, memo_flag: u8) -> Vec<u8> {
        // Present nullable fields: date, vendor, write count and memo.
        // Set the document bit independently of the numeric part.
        let mut bytes = vec![0, 0, 0x40, 1, 0xa4, 0x02, 0];
        if number.is_some() {
            bytes[5] |= 0x10;
        }
        bytes.extend_from_slice(&200u32.to_le_bytes());
        bytes.extend_from_slice(&201u32.to_le_bytes());
        bytes.extend_from_slice(
            &MaterializedPostingDate::from_ymd(2000, 2, 29)
                .unwrap()
                .raw_bits()
                .to_le_bytes(),
        );
        bytes.extend_from_slice(&10u32.to_le_bytes());
        bytes.extend_from_slice(&[0, memo_flag]);
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.push(0);
        if let Some(text) = number {
            bytes.push(text.len() as u8);
            bytes.extend_from_slice(text);
        }
        bytes.push(16);
        bytes.extend_from_slice(b"SAMPLE0000000001");
        bytes.push(0);
        bytes.extend_from_slice(&[0; 16]);
        bytes.extend_from_slice(&[0xff, 0, 130]);
        bytes.extend_from_slice(&[b'X'; 130]);
        bytes.extend_from_slice(&[0; 11]);
        let len = bytes.len() as u16;
        bytes[..2].copy_from_slice(&len.to_le_bytes());
        bytes
    }

    #[test]
    fn decodes_framed_header_number_and_retains_a_genuine_blank() {
        let fields = layout();
        let mut index = GeneralJournalHeaderIndex::default();
        let mut hdr = parse_header(&sample(Some(b"GJ-0007"), 0), &fields).unwrap();
        let date = hdr.date;
        index.insert(hdr);
        assert_eq!(index.document_number(200, date), Some(Some("GJ-0007")));
        assert_eq!(index.memo(200, date).flatten().unwrap(), "X".repeat(130));
        assert_eq!(index.document_number(201, date), None);
        assert_eq!(index.document_number(200, date + 1440), None);
        hdr = parse_header(&sample(None, 0), &fields).unwrap();
        assert!(matches!(hdr.number, HeaderText::Absent));
        index.insert(hdr);
        assert_eq!(
            index.document_number(200, date),
            None,
            "duplicate header is ambiguous"
        );
        let mut index = GeneralJournalHeaderIndex::default();
        index.insert(parse_header(&sample(None, 0), &fields).unwrap());
        assert_eq!(index.document_number(200, date), Some(None));
    }

    #[test]
    fn rejects_templates_and_malformed_framing_without_substituting_a_number() {
        let fields = layout();
        let mut index = GeneralJournalHeaderIndex::default();
        let hdr = parse_header(&sample(Some(b"0012"), 1), &fields).unwrap();
        let date = hdr.date;
        index.insert(hdr);
        assert_eq!(index.document_number(200, date), None);
        assert!(parse_header(&sample(Some(b"0012"), 2), &fields).is_none());
        let mut malformed = sample(Some(b"0012"), 0);
        *malformed.last_mut().unwrap() = 1;
        assert!(parse_header(&malformed, &fields).is_none());
        let mut malformed = sample(None, 0);
        let marker = malformed
            .windows(3)
            .position(|x| x == [0xff, 0, 130])
            .unwrap();
        malformed[marker + 1..marker + 3].copy_from_slice(&4096u16.to_be_bytes());
        assert!(parse_header(&malformed, &fields).is_none());
    }

    #[test]
    fn invalid_text_in_one_header_field_preserves_the_other() {
        let fields = layout();
        let mut index = GeneralJournalHeaderIndex::default();
        let header = parse_header(&sample(Some(&[0x81]), 0), &fields).unwrap();
        let date = header.date;
        index.insert(header);
        assert_eq!(index.document_number(200, date), None);
        assert_eq!(index.memo(200, date).flatten().unwrap().len(), 130);

        let mut sample = sample(Some(b"0007"), 0);
        let offset = sample.windows(3).position(|b| b == [0xff, 0, 130]).unwrap();
        sample[offset + 3] = 0x81;
        let mut index = GeneralJournalHeaderIndex::default();
        index.insert(parse_header(&sample, &fields).unwrap());
        assert_eq!(index.document_number(200, date), Some(Some("0007")));
        assert_eq!(index.memo(200, date), None);
    }
}
