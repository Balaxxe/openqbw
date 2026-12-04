//! Posted transaction headers supplying GL display fields for bills, vendor
//! credits and bill payments by check. These records never create postings.

use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

use crate::{
    AccountingDate, Enterprise24AccountingTable, EnterprisePostingTransactionType,
    EnterpriseTableStoreScan, MaterializedPostingDate, MaterializedSysTableCollection, SysColumn,
    enterprise24_accounting_pipeline::forwarding_locator,
    enterprise24_schema_manifest::validated_table_columns,
    materialized_general_journal_posting::{decode_journal_text, take_journal_text},
};

type Kind = EnterprisePostingTransactionType;
type Location = (u64, u16);
type Layout = (u16, usize, bool);

/// Fields from a unique header of the same family, master and business date.
#[derive(Debug)]
pub(crate) struct BillHeaderDetails {
    /// Source posting target when its ownership is unambiguous.
    pub(crate) source_target: Option<u32>,
    pub(crate) vendor_id: Option<u32>,
    number: Option<Option<String>>,
    memo: Option<Option<String>>,
}

impl BillHeaderDetails {
    /// Outer None means the field is unreadable, Some(None) is an observed NULL.
    pub(crate) fn document_number(&self) -> Option<Option<&str>> {
        self.number.as_ref().map(Option::as_deref)
    }

    pub(crate) fn memo(&self) -> Option<Option<&str>> {
        self.memo.as_ref().map(Option::as_deref)
    }
}

#[derive(Debug)]
struct Header {
    kind: Kind,
    date: AccountingDate,
    fields: BillHeaderDetails,
}

type Headers = BTreeMap<u32, Option<Header>>;

#[derive(Debug, Default)]
pub(crate) struct BillHeaderIndex {
    bills: Headers,
    payments: Headers,
}

impl BillHeaderIndex {
    pub(crate) fn from_scan(
        scan: &EnterpriseTableStoreScan,
        tables: &MaterializedSysTableCollection,
        columns: &[SysColumn],
    ) -> Self {
        Self {
            bills: collect_headers(
                Enterprise24AccountingTable::BillHeader,
                scan,
                tables,
                columns,
            ),
            payments: collect_headers(
                Enterprise24AccountingTable::BillPaymentCheckHeader,
                scan,
                tables,
                columns,
            ),
        }
    }

    pub(crate) fn lookup(
        &self,
        kind: Kind,
        master: u32,
        date: AccountingDate,
    ) -> Option<&BillHeaderDetails> {
        let headers = match kind {
            Kind::Bill | Kind::VendorCredit => &self.bills,
            Kind::BillPaymentCheck => &self.payments,
            _ => return None,
        };
        let row = headers.get(&master)?.as_ref()?;
        (row.kind == kind && row.date == date).then_some(&row.fields)
    }
}

fn collect_headers(
    table: Enterprise24AccountingTable,
    scan: &EnterpriseTableStoreScan,
    tables: &MaterializedSysTableCollection,
    columns: &[SysColumn],
) -> Headers {
    let id = table.id();
    let Some(expected) = tables.table(id) else {
        return Headers::new();
    };
    if tables.require_unambiguous_tables(&[id]).is_err() {
        return Headers::new();
    }
    let Ok(layout) = validated_table_columns(columns, id) else {
        return Headers::new();
    };
    let layout: Vec<_> = layout
        .into_iter()
        .map(|c| (c.domain_id, c.width as usize, c.nulls == b'Y'))
        .collect();
    let mut headers = Headers::new();
    let mut source_claims = BTreeMap::<u32, usize>::new();
    let mut all_source_ids_present = true;
    let mut locations = BTreeSet::<Location>::new();
    let mut destinations = BTreeSet::<Location>::new();
    let mut complete = true;
    let consensus = scan.visit_consensus_records_with_locations(id, |page, slot, bytes| {
        if let Some(destination) = forwarding_locator(bytes) {
            // Only independently present same-table records are eligible alias targets.
            complete &= destinations.insert(destination) && destination != (page, slot);
            return;
        }
        let Some(master) = header_master(table, bytes) else {
            complete = false;
            return;
        };
        // The first two catalog columns are mandatory u32 master and target IDs.
        // Count every physical Bill header, even if its later fields are unreadable.
        // A duplicate target invalidates only its use as a chain anchor.
        if table == Enterprise24AccountingTable::BillHeader {
            if let Some(target) = bytes
                .get(11..15)
                .and_then(|v| v.try_into().ok())
                .map(u32::from_le_bytes)
            {
                *source_claims.entry(target).or_default() += 1;
            } else {
                all_source_ids_present = false;
            }
        }
        complete &= locations.insert((page, slot));
        match headers.entry(master) {
            Entry::Vacant(e) => {
                e.insert(decode_header(table, bytes, &layout));
            }
            Entry::Occupied(mut e) => {
                e.insert(None);
            }
        }
    });
    if consensus
        && complete
        && locations.len() as u64 == expected.row_count
        && destinations.is_subset(&locations)
    {
        if table == Enterprise24AccountingTable::BillHeader {
            for header in headers.values_mut().flatten() {
                header.fields.source_target = header.fields.source_target.filter(|target| {
                    all_source_ids_present && source_claims.get(target) == Some(&1)
                });
            }
        }
        headers
    } else {
        Headers::new()
    }
}

/// Both header tables have a two-byte carrier, nineteen nullable columns
/// encoded MSB-first, then a mandatory 32-bit transaction identifier.
fn header_master(table: Enterprise24AccountingTable, bytes: &[u8]) -> Option<u32> {
    let prefix = bytes.get(..11)?;
    // The final five bits are outside the nineteen catalog nullable columns.
    // Each header family has its own fixed, independently witnessed remainder.
    let remainder = match table {
        Enterprise24AccountingTable::BillHeader => 0x04,
        Enterprise24AccountingTable::BillPaymentCheckHeader => 0x08,
        _ => return None,
    };
    if usize::from(u16::from_le_bytes([prefix[0], prefix[1]])) != bytes.len()
        || prefix[2..4] != [0x40, 2]
        || prefix[6] & 0x1f != remainder
    {
        return None;
    }
    let master = u32::from_le_bytes(prefix[7..11].try_into().ok()?);
    (master != 0).then_some(master)
}

fn decode_header(
    table: Enterprise24AccountingTable,
    bytes: &[u8],
    layout: &[Layout],
) -> Option<Header> {
    let bill = table == Enterprise24AccountingTable::BillHeader;
    let mut cursor = bytes.get(7..)?;
    let mut bit = 0usize;
    let mut kind = (!bill).then_some(Kind::BillPaymentCheck);
    let mut date = None;
    let mut posted = true;
    let mut fields = BillHeaderDetails {
        source_target: None,
        vendor_id: None,
        number: Some(None),
        memo: Some(None),
    };
    for (i, &(domain, width, nullable)) in layout.iter().enumerate() {
        if nullable {
            let present = bytes.get(4 + bit / 8)? & (0x80 >> (bit % 8)) != 0;
            bit += 1;
            if !present {
                continue;
            }
        }
        let field = match domain {
            9 => take_journal_text(&mut cursor, width)?,
            1 | 2 | 4 | 6 | 13 | 24 => {
                let buf = cursor.split_off(..width)?;
                if domain == 24 && !matches!(buf, [0 | 1]) {
                    return None;
                }
                buf
            }
            _ => return None,
        };
        match (bill, i + 1) {
            (true, 2) => fields.source_target = Some(u32::from_le_bytes(field.try_into().ok()?)),
            (_, 3) => {
                date = Some(
                    MaterializedPostingDate::from_raw_bits(u32::from_le_bytes(
                        field.try_into().ok()?,
                    ))
                    .ok()?
                    .accounting_date(),
                )
            }
            (true, 4) => {
                kind = match u16::from_le_bytes(field.try_into().ok()?) {
                    9 => Some(Kind::Bill),
                    12 => Some(Kind::VendorCredit),
                    _ => None,
                }
            }
            (true, 5) | (false, 4) => {
                fields.vendor_id = Some(u32::from_le_bytes(field.try_into().ok()?))
            }
            (true, 6) | (false, 5)
                if field.len() != 16 || !field.iter().all(u8::is_ascii_alphanumeric) =>
            {
                return None;
            }
            (_, 13) => fields.number = decode_journal_text(field).map(Some),
            (true, 17 | 18) | (false, 8 | 25) => posted &= field == [0],
            (true, 31) | (false, 30) => fields.memo = decode_journal_text(field).map(Some),
            _ => {}
        }
    }
    let tail: &[u8] = if bill { &[0; 3] } else { &[0; 4] };
    if cursor != tail || !posted {
        return None;
    }
    Some(Header {
        kind: kind?,
        date: date?,
        fields,
    })
}
#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn layout(kind: Kind) -> Vec<Layout> {
        let id = if kind == Kind::BillPaymentCheck {
            "3038"
        } else {
            "3040"
        };
        include_str!("enterprise24_accounting_pipeline/bill_catalog.txt")
            .lines()
            .skip(1)
            .map(str::split_whitespace)
            .filter_map(|mut parts| {
                if parts.next()? != id {
                    return None;
                }
                let fields: Vec<_> = parts.collect();
                Some((
                    fields[2].parse().unwrap(),
                    fields[3].parse().unwrap(),
                    fields[5] == "Y",
                ))
            })
            .collect()
    }

    pub(crate) fn sample_header(
        kind: Kind,
        master: u32,
        date_raw: u32,
        vendor: Option<u32>,
        number: Option<&[u8]>,
        memo: Option<&[u8]>,
    ) -> Vec<u8> {
        let bill = kind != Kind::BillPaymentCheck;
        let mut bytes = vec![0, 0, 0x40, 2, 0, 0, if bill { 0x04 } else { 0x08 }];
        let mut bit = 0usize;
        for (i, &(domain, width, nullable)) in layout(kind).iter().enumerate() {
            let ord = i + 1;
            let present = match (bill, ord) {
                (_, 3) | (true, 4) => true,
                (true, 5) | (false, 4) => vendor.is_some(),
                // A vendor Bill includes all fields in the ordinary 0xff header prefix.
                (true, 7..=11) => vendor.is_some(),
                (_, 13) => number.is_some(),
                (true, 31) | (false, 30) => memo.is_some(),
                _ => !nullable,
            };
            if nullable {
                if present {
                    bytes[4 + bit / 8] |= 0x80 >> (bit % 8);
                }
                bit += 1;
                if !present {
                    continue;
                }
            }
            let text = match (bill, ord) {
                (true, 6) | (false, 5) => Some(b"SAMPLE0000000001".as_slice()),
                (true, 7) => Some(b"TESTCONTACT00001".as_slice()),
                (_, 13) => number,
                (true, 31) | (false, 30) => memo,
                _ => None,
            };
            if domain == 9 {
                let text = text.unwrap();
                if text.len() > 127 {
                    bytes.push(0xff);
                    bytes.extend_from_slice(&(text.len() as u16).to_be_bytes());
                } else {
                    bytes.push(text.len() as u8);
                }
                bytes.extend_from_slice(text);
                continue;
            }
            let value = match (bill, ord) {
                (_, 1) => master,
                (_, 2) => master + 1,
                (_, 3) => date_raw,
                (true, 4) => {
                    if kind == Kind::VendorCredit {
                        12
                    } else {
                        9
                    }
                }
                (true, 5) | (false, 4) => vendor.unwrap(),
                _ => 0,
            };
            bytes.extend_from_slice(&u64::from(value).to_le_bytes()[..width]);
        }
        bytes.extend_from_slice(if bill { &[0; 3][..] } else { &[0; 4][..] });
        let length = bytes.len() as u16;
        bytes[..2].copy_from_slice(&length.to_le_bytes());
        bytes
    }

    fn table(kind: Kind) -> Enterprise24AccountingTable {
        if kind == Kind::BillPaymentCheck {
            Enterprise24AccountingTable::BillPaymentCheckHeader
        } else {
            Enterprise24AccountingTable::BillHeader
        }
    }

    #[test]
    fn distinguishes_bill_credit_and_payment_and_preserves_blank_and_long_text() {
        let date = MaterializedPostingDate::from_ymd(2001, 4, 2).unwrap();
        for kind in [Kind::Bill, Kind::VendorCredit, Kind::BillPaymentCheck] {
            let test_memo = [b'm'; 180];
            let sample = sample_header(
                kind,
                70,
                date.raw_bits(),
                Some(11),
                Some(b"PV-0001"),
                Some(&test_memo),
            );
            assert_eq!(header_master(table(kind), &sample), Some(70));
            let header = decode_header(table(kind), &sample, &layout(kind)).unwrap();
            assert_eq!((header.kind, header.date), (kind, date.accounting_date()));
            assert_eq!(header.fields.vendor_id, Some(11));
            assert_eq!(header.fields.document_number(), Some(Some("PV-0001")));
            assert_eq!(
                header.fields.memo().flatten().unwrap().as_bytes(),
                test_memo
            );
            let null = sample_header(kind, 70, date.raw_bits(), None, None, Some(b""));
            let header = decode_header(table(kind), &null, &layout(kind)).unwrap();
            assert_eq!(header.fields.vendor_id, None);
            assert_eq!(header.fields.document_number(), Some(None));
            assert_eq!(header.fields.memo(), Some(Some("")));
        }
    }

    #[test]
    fn unreadable_encoding_stays_distinct_from_absent_text_and_invalid_framing() {
        let date = MaterializedPostingDate::from_ymd(2001, 4, 2).unwrap();
        let kind = Kind::Bill;
        let invalid = sample_header(kind, 70, date.raw_bits(), None, Some(b"001"), Some(&[0x81]));
        let hdr = decode_header(table(kind), &invalid, &layout(kind)).unwrap();
        assert_eq!(hdr.fields.memo(), None);
        assert_eq!(hdr.fields.document_number(), Some(Some("001")));
        let mut corrupt = sample_header(kind, 70, date.raw_bits(), None, None, Some(&[b'z'; 128]));
        let marker = corrupt
            .windows(3)
            .position(|b| b == [0xff, 0, 128])
            .unwrap();
        corrupt[marker + 1..marker + 3].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(decode_header(table(kind), &corrupt, &layout(kind)).is_none());
    }

    #[test]
    fn rejects_non_posting_and_memorized_headers_in_both_tables() {
        let date = MaterializedPostingDate::from_ymd(2001, 4, 2).unwrap();
        for kind in [Kind::Bill, Kind::BillPaymentCheck] {
            let mut flagged = sample_header(kind, 31, date.raw_bits(), None, None, None);
            // The synthetic Bill and payment carry only the date (and Bill view)
            // before the mandatory QB identity and the initial lifecycle flags.
            let no_post = if kind == Kind::Bill { 38 } else { 36 };
            flagged[no_post] = 1;
            assert!(decode_header(table(kind), &flagged, &layout(kind)).is_none());
            flagged[no_post] = 0;
            let memorized = if kind == Kind::Bill {
                no_post + 1
            } else {
                no_post + 6
            };
            flagged[memorized] = 1;
            assert!(decode_header(table(kind), &flagged, &layout(kind)).is_none());
        }
    }
}
