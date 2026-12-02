//! Same-slot descriptive fields for Deposit and Check lines.

use std::collections::BTreeMap;

use crate::{
    Enterprise24AccountingTable, EnterpriseTableStoreScan, JournalNameKind,
    MaterializedSysTableCollection, SysColumn, bank_field_cursor::BankColumn,
    check_documents::decode_check_line_details, deposit_line_details::decode_deposit_line_details,
    enterprise_table_scan::collect_consensus_slot_fields,
};

/// Each outer None is unavailable evidence. An inner None is a verified
/// absent field. A present empty string remains distinct from either.
#[derive(Debug, Default, Eq, PartialEq)]
pub(crate) struct BankLineFields {
    pub(crate) name: Option<Option<(JournalNameKind, u32)>>,
    pub(crate) number: Option<Option<String>>,
    pub(crate) memo: Option<Option<String>>,
}

impl BankLineFields {
    fn reconcile(&mut self, other: Self) -> bool {
        if self.name != other.name {
            self.name = None;
        }
        if self.number != other.number {
            self.number = None;
        }
        if self.memo != other.memo {
            self.memo = None;
        }
        self.name.is_some() || self.number.is_some() || self.memo.is_some()
    }
}

type Slots = BTreeMap<(u64, u16), BankLineFields>;

#[derive(Default)]
pub(crate) struct BankLineIndex {
    deposits: Slots,
    checks: Slots,
}

impl BankLineIndex {
    pub(crate) fn from_scan(
        scan: &EnterpriseTableStoreScan,
        tables: &MaterializedSysTableCollection,
        columns: &[SysColumn],
    ) -> Self {
        let collect = |table, decode: fn(&[u8], &[BankColumn]) -> Option<BankLineFields>| {
            let Some((groups, columns)) = scan.attested_line_table(table, tables, columns) else {
                return Slots::new();
            };
            let layout = columns
                .iter()
                .map(|c| (c.domain_id, c.width as usize, c.nulls == b'Y'))
                .collect::<Vec<_>>();
            collect_consensus_slot_fields(
                groups,
                |bytes| decode(bytes, &layout),
                BankLineFields::reconcile,
            )
        };
        Self {
            deposits: collect(
                Enterprise24AccountingTable::DepositLine,
                decode_deposit_line_details,
            ),
            checks: collect(
                Enterprise24AccountingTable::CheckLine,
                decode_check_line_details,
            ),
        }
    }

    pub(crate) fn get(
        &self,
        table: Enterprise24AccountingTable,
        page: u64,
        slot: u16,
    ) -> Option<&BankLineFields> {
        let slots = match table {
            Enterprise24AccountingTable::DepositLine => &self.deposits,
            Enterprise24AccountingTable::CheckLine => &self.checks,
            _ => return None,
        };
        slots.get(&(page, slot))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        EnterpriseTablePageCandidateGroup, enterprise_table_scan::tests::single_slot_candidate,
    };

    // A tiny synthetic payload exercises consensus independently of either
    // transaction grammar. Each slot has a typed name, original number and memo.
    fn collect(rows: &[Option<[u8; 3]>]) -> Slots {
        let group = EnterpriseTablePageCandidateGroup {
            raw_page_number: 1,
            candidates: rows
                .iter()
                .map(|row| {
                    let bytes = row.map(|[name, number, memo]| [7, 0, 0x40, 2, name, number, memo]);
                    single_slot_candidate(
                        Enterprise24AccountingTable::DepositLine.id(),
                        bytes.as_ref().map(|b| b.as_slice()),
                    )
                })
                .collect(),
            directory_counts: vec![],
        };
        collect_consensus_slot_fields(
            &[group],
            |row| {
                let name = match row[4] {
                    1 => JournalNameKind::Customer,
                    2 => JournalNameKind::Vendor,
                    _ => return None,
                };
                let text = |byte| match byte {
                    0 => Some(None),
                    1 => Some(Some(String::new())),
                    2 => Some(Some("0007".into())),
                    3 => Some(Some("7".into())),
                    _ => None,
                };
                Some(BankLineFields {
                    name: Some(Some((name, 9))),
                    number: text(row[5]),
                    memo: text(row[6]),
                })
            },
            BankLineFields::reconcile,
        )
    }

    #[test]
    fn each_line_field_requires_agreement_across_every_candidate_for_its_slot() {
        use JournalNameKind::{Customer, Vendor};
        let source = Some([1, 2, 0]);
        let changed = Some([1, 2, 1]);
        for rows in [[source, changed, source], [changed, source, changed]] {
            let slots = collect(&rows);
            let fields = &slots[&(1, 0)];
            assert_eq!(fields.name, Some(Some((Customer, 9))));
            assert_eq!(fields.number.as_ref().unwrap().as_deref(), Some("0007"));
            // NULL and an explicit empty string disagree, even after seeing
            // a third copy of the initial row.
            assert_eq!(fields.memo, None);
        }
        let slots = collect(&[Some([2, 2, 0]), Some([2, 3, 0])]);
        assert_eq!(slots[&(1, 0)].name, Some(Some((Vendor, 9))));
        assert_eq!(slots[&(1, 0)].number, None);
        assert_eq!(slots[&(1, 0)].memo, Some(None));
        let slots = collect(&[Some([1, 2, 1]), Some([2, 2, 1])]);
        assert_eq!(slots[&(1, 0)].name, None);
        assert_eq!(slots[&(1, 0)].memo.as_ref().unwrap().as_deref(), Some(""));
        let slots = collect(&[source, Some([1, 2, 9])]);
        assert_eq!(slots[&(1, 0)].memo, None);
        assert_eq!(
            slots[&(1, 0)].number.as_ref().unwrap().as_deref(),
            Some("0007")
        );
        for rows in [[source, None], [None, source], [source, Some([9, 2, 0])]] {
            assert!(collect(&rows).is_empty());
        }
    }
}
