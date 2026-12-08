//! Desktop display fields in the materialized Check header and posting target.
use crate::{
    AccountingDate, Enterprise24AccountingTable, EnterpriseTableStoreScan, JournalNameKind,
    MaterializedPostingDate, MaterializedSysTableCollection, SysColumn, TransactionId,
    bank_field_cursor::{BankColumn, walk_bank_fields},
    bank_line_index::BankLineFields,
    enterprise24_schema_manifest::validated_table_columns,
    materialized_general_journal_posting::decode_journal_text,
};
use std::collections::{BTreeMap, btree_map::Entry};

#[derive(Debug)]
pub(crate) struct CheckHeaderDetails {
    date: AccountingDate,
    split_source: Option<u32>,
    number: Option<Option<String>>,
    memo: Option<Option<String>>,
}

impl CheckHeaderDetails {
    pub(crate) fn split_source(&self) -> Option<u32> {
        self.split_source
    }
    pub(crate) fn document_number(&self) -> Option<Option<&str>> {
        self.number.as_ref().map(Option::as_deref)
    }
    pub(crate) fn memo(&self) -> Option<Option<&str>> {
        self.memo.as_ref().map(Option::as_deref)
    }
}

#[derive(Debug, Default)]
pub(crate) struct CheckHeaderIndex(BTreeMap<TransactionId, Option<CheckHeaderDetails>>);

impl CheckHeaderIndex {
    pub(crate) fn from_scan(
        scan: &EnterpriseTableStoreScan,
        tables: &MaterializedSysTableCollection,
        columns: &[SysColumn],
    ) -> Self {
        let id = Enterprise24AccountingTable::CheckHeader.id();
        let Some(expected) = tables.table(id) else {
            return Self::default();
        };
        if tables.require_unambiguous_tables(&[id]).is_err() {
            return Self::default();
        }
        let Ok(columns) = validated_table_columns(columns, id) else {
            return Self::default();
        };
        let layout: Vec<_> = columns
            .into_iter()
            .map(|c| (c.domain_id, c.width as usize, c.nulls == b'Y'))
            .collect();
        Self::from_headers(expected.row_count, &layout, |visit| {
            scan.visit_consensus_records(id, visit)
        })
    }

    fn from_headers(
        expected_count: u64,
        layout: &[BankColumn],
        visit: impl FnOnce(&mut dyn FnMut(&[u8])) -> bool,
    ) -> Self {
        let mut source_counts = BTreeMap::<u32, usize>::new();
        let mut source_ids_complete = true;
        let mut result = Self::default();
        let mut count = 0u64;
        let mut complete = true;
        let agreed = visit(&mut |bytes| {
            let Some(master) = header_master(bytes) else {
                complete = false;
                return;
            };
            // Source target follows the mandatory master. Count all claims,
            // including inactive or otherwise unsupported header rows.
            match bytes.get(12..16).and_then(u32_field) {
                Some(id) => {
                    *source_counts.entry(id).or_default() += 1;
                }
                None => source_ids_complete = false,
            }
            count += 1;
            match result
                .0
                .entry(TransactionId::from_enterprise24_record(u64::from(master)))
            {
                Entry::Occupied(mut e) => {
                    e.insert(None);
                }
                Entry::Vacant(e) => {
                    e.insert(decode_header(bytes, layout));
                }
            }
        });
        if agreed && complete && count == expected_count {
            for header in result.0.values_mut().flatten() {
                header.split_source = header
                    .split_source
                    .filter(|id| source_ids_complete && source_counts.get(id) == Some(&1));
            }
            result
        } else {
            Self::default()
        }
    }

    pub(crate) fn lookup(
        &self,
        master: &TransactionId,
        date: AccountingDate,
    ) -> Option<&CheckHeaderDetails> {
        let row = self.0.get(master)?.as_ref()?;
        (row.date == date).then_some(row)
    }
}

fn u32_field(bytes: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}
fn header_master(bytes: &[u8]) -> Option<u32> {
    if bytes.get(2..4)? != [0x40, 2] || bytes.get(7)? & 0x7f != 0x20 {
        return None;
    }
    u32_field(bytes.get(8..12)?).filter(|v| *v != 0)
}
fn identity(bytes: &[u8]) -> bool {
    bytes.len() == 16 && bytes.iter().all(u8::is_ascii_alphanumeric)
}

fn decode_header(bytes: &[u8], layout: &[BankColumn]) -> Option<CheckHeaderDetails> {
    header_master(bytes)?;
    let mut date = None;
    let mut source = None;
    let mut split = false;
    let mut number = Some(None);
    let mut memo = Some(None);
    let tail = walk_bank_fields(bytes, 4, layout, |ordinal, field| {
        match ordinal {
            2 => source = field.and_then(u32_field).filter(|&id| id != 0),
            3 => {
                date = Some(
                    MaterializedPostingDate::from_raw_bits(u32_field(field?)?)
                        .ok()?
                        .accounting_date(),
                )
            }
            4 if field != Some(&[3, 0]) => return None,
            9 if !identity(field?) => return None,
            16 => number = field.map_or(Some(None), |v| decode_journal_text(v).map(Some)),
            20 | 21 if field != Some(&[0]) => return None,
            22 => split = field == Some(&[1]),
            35 => memo = field.map_or(Some(None), |v| decode_journal_text(v).map(Some)),
            _ => {}
        }
        Some(())
    })?;
    if tail != [0; 4] {
        return None;
    }
    Some(CheckHeaderDetails {
        date: date?,
        split_source: source.filter(|_| split),
        number,
        memo,
    })
}

/// The amount-less Check companion has neither account nor amount, so it
/// cannot supply report line fields. An explicit zero amount is eligible.
pub(crate) fn decode_check_line_details(
    bytes: &[u8],
    layout: &[BankColumn],
) -> Option<BankLineFields> {
    if bytes.get(2) != Some(&0) || layout.len() != 90 {
        return None;
    }
    let mut parties = [None; 4];
    let mut roles = [None; 2];
    let mut memo = None;
    let tail = walk_bank_fields(bytes, 3, layout, |ordinal, field| {
        match ordinal {
            1..=3 if u32_field(field?)? == 0 => return None,
            4 => {
                MaterializedPostingDate::from_raw_bits(u32_field(field?)?).ok()?;
            }
            5 if field != Some(&[3, 0]) => return None,
            7..=10 => {
                if let Some(raw) = field {
                    parties[ordinal - 7] = Some(u32_field(raw)?);
                }
            }
            38..=39 => {
                if let Some(raw) = field {
                    roles[ordinal - 38] = Some(u16::from_le_bytes(raw.try_into().ok()?));
                }
            }
            25 => {
                field?;
            }
            27 | 28 if field != Some(&[0]) => return None,
            60 if !identity(field?) => return None,
            63 => memo = field,
            _ => {}
        }
        Some(())
    })?;
    if !tail.is_empty() {
        return None;
    }
    // The Check target has one typed party. A line-item vendor can be present
    // when the transaction role is 104. The bank and its split can then name
    // different vendors, each identified by its own target.
    let name = match (roles, parties) {
        ([Some(101), Some(101 | 105)] | [Some(104), Some(101)], [None, Some(id), None, None])
            if id != 0 =>
        {
            Some(Some((JournalNameKind::Vendor, id)))
        }
        ([Some(105), Some(105)], [None, None, None, None]) => Some(None),
        _ => None,
    };
    Some(BankLineFields {
        name,
        number: None,
        memo: memo.map_or(Some(None), |v| decode_journal_text(v).map(Some)),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::BTreeMap;

    pub(crate) fn layout(table: u32) -> Vec<BankColumn> {
        include_str!("enterprise24_accounting_pipeline/bank_catalog.txt")
            .lines()
            .filter_map(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                (fields.first()?.parse::<u32>().ok()? == table).then(|| {
                    (
                        fields[3].parse().unwrap(),
                        fields[4].parse().unwrap(),
                        fields[6] == "Y",
                    )
                })
            })
            .collect()
    }

    pub(crate) fn encode(table: u32, fields: BTreeMap<usize, Vec<u8>>) -> Vec<u8> {
        let columns = layout(table);
        let header = table == 3045;
        let start = if header { 4 } else { 3 };
        let mut bytes = vec![0; start + columns.iter().filter(|c| c.2).count().div_ceil(8)];
        if header {
            bytes[2..4].copy_from_slice(&[0x40, 2]);
            bytes[7] = 0x20;
        }
        let mut bit = 0;
        for (i, (domain, width, nullable)) in columns.into_iter().enumerate() {
            let field = fields.get(&(i + 1));
            if nullable {
                if field.is_some() {
                    bytes[start + bit / 8] |= 0x80 >> (bit % 8);
                }
                bit += 1;
                if field.is_none() {
                    continue;
                }
            }
            if let Some(value) = field {
                if domain == 9 {
                    if value.len() < 128 {
                        bytes.push(value.len() as u8);
                    } else {
                        bytes.push(0xff);
                        bytes.extend(u16::try_from(value.len()).unwrap().to_be_bytes());
                    }
                }
                bytes.extend(value);
            } else {
                bytes.resize(bytes.len() + width, 0);
            }
        }
        if header {
            bytes.extend([0; 4]);
        }
        let size = u16::try_from(bytes.len()).unwrap();
        bytes[..2].copy_from_slice(&size.to_le_bytes());
        bytes
    }

    pub(crate) fn sample_header(
        master: u32,
        date_raw: u32,
        name: Option<(JournalNameKind, u32)>,
        number: Option<&[u8]>,
        memo: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut fields = BTreeMap::from([
            (1, master.to_le_bytes().to_vec()),
            (2, (master + 1).to_le_bytes().to_vec()),
            (3, date_raw.to_le_bytes().to_vec()),
            (4, 3u16.to_le_bytes().to_vec()),
            (9, b"SAMPLEABM1234567".to_vec()),
        ]);
        let role = if let Some((kind, id)) = name {
            let (ordinal, role) = match kind {
                JournalNameKind::Customer => (5, 100u16),
                JournalNameKind::Vendor => (6, 101),
                JournalNameKind::Employee => (7, 102),
                JournalNameKind::Other => (8, 103),
            };
            fields.insert(ordinal, id.to_le_bytes().to_vec());
            role
        } else {
            105
        };
        fields.insert(29, role.to_le_bytes().to_vec());
        if let Some(text) = number {
            fields.insert(16, text.to_vec());
        }
        if let Some(text) = memo {
            fields.insert(35, text.to_vec());
        }
        encode(3045, fields)
    }

    pub(crate) fn sample_line(
        master: u32,
        target: u32,
        account: u32,
        date_raw: u32,
        amount: &[u8],
        memo: Option<&[u8]>,
        source: bool,
    ) -> Vec<u8> {
        sample_line_with_vendor(master, target, account, date_raw, amount, memo, source, 7)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sample_line_with_vendor(
        master: u32,
        target: u32,
        account: u32,
        date_raw: u32,
        amount: &[u8],
        memo: Option<&[u8]>,
        source: bool,
        vendor: u32,
    ) -> Vec<u8> {
        let mut fields = BTreeMap::from([
            (1, target.to_le_bytes().to_vec()),
            (2, master.to_le_bytes().to_vec()),
            (3, account.to_le_bytes().to_vec()),
            (4, date_raw.to_le_bytes().to_vec()),
            (5, 3u16.to_le_bytes().to_vec()),
            (8, vendor.to_le_bytes().to_vec()),
            (11, (target + 1).to_le_bytes().to_vec()),
            (14, account.to_le_bytes().to_vec()),
            (15, b"SAMPLEABM1234567".to_vec()),
            (16, 1u32.to_le_bytes().to_vec()),
            (18, 1u32.to_le_bytes().to_vec()),
            (19, 2u32.to_le_bytes().to_vec()),
            (20, 3u32.to_le_bytes().to_vec()),
            (21, 4u32.to_le_bytes().to_vec()),
            (24, 1u32.to_le_bytes().to_vec()),
            (25, amount.to_vec()),
            (26, vec![u8::from(source)]),
            (33, vec![u8::from(!source)]),
            (
                38,
                (if source { 101u16 } else { 104 }).to_le_bytes().to_vec(),
            ),
            (
                39,
                (if source { 105u16 } else { 101 }).to_le_bytes().to_vec(),
            ),
            (60, b"SAMPLEABM1234567".to_vec()),
            (64, amount.to_vec()),
            (65, amount.to_vec()),
            (78, amount.to_vec()),
            (81, 1u16.to_le_bytes().to_vec()),
            (88, 1u32.to_le_bytes().to_vec()),
        ]);
        if source {
            fields.remove(&15);
            fields.insert(22, b"SAMPLE-LINE-0001".to_vec());
        }
        if let Some(text) = memo {
            fields.insert(63, text.to_vec());
        }
        encode(3047, fields)
    }

    fn date_raw() -> u32 {
        MaterializedPostingDate::from_ymd(2001, 3, 4)
            .unwrap()
            .raw_bits()
    }

    #[test]
    fn posted_check_header_preserves_original_number_and_memo() {
        for number in [None, Some(b"".as_slice()), Some(b"0001-A".as_slice())] {
            let row = sample_header(
                40,
                date_raw(),
                Some((JournalNameKind::Vendor, 11)),
                number,
                Some(b"header memo"),
            );
            let read = decode_header(&row, &layout(3045)).unwrap();
            assert_eq!(
                read.document_number(),
                Some(number.map(|v| std::str::from_utf8(v).unwrap()))
            );
            assert_eq!(read.memo(), Some(Some("header memo")));
        }
        let row = sample_header(40, date_raw(), None, None, None);
        let r = decode_header(&row, &layout(3045)).unwrap();
        assert_eq!((r.document_number(), r.memo()), (Some(None), Some(None)));
    }

    #[test]
    fn split_header_targets_must_be_unambiguous_across_masters() {
        let date = MaterializedPostingDate::from_ymd(2002, 3, 4).unwrap();
        let master = 11u32;
        let distinct = 13u32;
        let (first, _) = crate::check_split_links::tests::chain_fixture(
            master,
            [20, 21, 22, 23],
            [1, 2],
            date.raw_bits(),
        );
        let (second, _) = crate::check_split_links::tests::chain_fixture(
            distinct,
            [20, 31, 32, 33],
            [1, 2],
            date.raw_bits(),
        );
        let headers = CheckHeaderIndex::from_headers(2, &layout(3045), |visit| {
            visit(&first);
            visit(&second);
            true
        });
        for id in [master, distinct] {
            let observed = headers
                .lookup(
                    &TransactionId::from_enterprise24_record(id.into()),
                    date.accounting_date(),
                )
                .unwrap();
            assert_eq!(observed.split_source(), None);
            assert_eq!(observed.document_number(), Some(Some("0007")));
            assert_eq!(observed.memo(), Some(Some("Check header")));
        }
    }

    #[test]
    fn nonposting_headers_are_ineligible() {
        let columns = layout(3045);
        let row = sample_header(
            40,
            date_raw(),
            Some((JournalNameKind::Vendor, 11)),
            Some(b"12"),
            None,
        );
        let mut positions = BTreeMap::new();
        walk_bank_fields(&row, 4, &columns, |ordinal, field| {
            if let Some(field) = field {
                positions.insert(ordinal, field.as_ptr() as usize - row.as_ptr() as usize);
            }
            Some(())
        })
        .unwrap();
        for ordinal in [20, 21] {
            let mut unposted = row.clone();
            unposted[positions[&ordinal]] = 1;
            assert!(decode_header(&unposted, &columns).is_none());
        }
    }

    #[test]
    fn split_vendor_and_memo_are_independent_fields() {
        let columns = layout(3047);
        let source =
            sample_line_with_vendor(8, 9, 1, date_raw(), &[1, 0x3f, 2], Some(b"source"), true, 4);
        let mut split = sample_line_with_vendor(
            8,
            10,
            2,
            date_raw(),
            &[1, 0xbf, 2],
            Some(b"split"),
            false,
            5,
        );
        for (row, id) in [(&source, 4), (&split, 5)] {
            let fields = decode_check_line_details(row, &columns).unwrap();
            assert_eq!(fields.name, Some(Some((JournalNameKind::Vendor, id))));
            assert_eq!(fields.number, None);
        }
        let mut line_role = 0;
        let mut memo = 0;
        walk_bank_fields(&split, 3, &columns, |ordinal, field| {
            if matches!(ordinal, 39 | 63) {
                let offset = field?.as_ptr() as usize - split.as_ptr() as usize;
                if ordinal == 39 {
                    line_role = offset
                } else {
                    memo = offset
                }
            }
            Some(())
        })
        .unwrap();
        split[line_role] = 100;
        let fields = decode_check_line_details(&split, &columns).unwrap();
        assert_eq!(fields.name, None);
        assert_eq!(fields.memo, Some(Some("split".to_owned())));
        split[line_role] = 101;
        split[memo] = 0x81;
        let fields = decode_check_line_details(&split, &columns).unwrap();
        assert_eq!(fields.name, Some(Some((JournalNameKind::Vendor, 5))));
        assert_eq!(fields.memo, None);
    }

    #[test]
    fn line_memo_distinguishes_null_empty_zero_and_malformed() {
        let columns = layout(3047);
        for memo in [None, Some(b"".as_slice()), Some(&[b'M'; 256][..])] {
            let row = sample_line(40, 41, 12, date_raw(), &[0, 0x81], memo, false);
            assert_eq!(
                decode_check_line_details(&row, &columns).unwrap().memo,
                Some(memo.map(|v| std::str::from_utf8(v).unwrap().to_owned()))
            );
            let mut companion = row.clone();
            companion[3] = 0x64;
            assert_eq!(decode_check_line_details(&companion, &columns), None);
            let mut extra = row;
            extra.push(0);
            let size = extra.len() as u16;
            extra[..2].copy_from_slice(&size.to_le_bytes());
            assert_eq!(decode_check_line_details(&extra, &columns), None);
        }
    }
}
