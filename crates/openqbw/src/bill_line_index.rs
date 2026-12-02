//! Bill-line memos bound to a physical slot in one snapshot's selected scan.

use std::collections::BTreeMap;

use crate::{
    Enterprise24AccountingTable, EnterpriseTablePageCandidateGroup, EnterpriseTableStoreScan,
    MaterializedSysTableCollection, SysColumn, bill_line_details::decode_bill_line_memo,
    enterprise24_schema_manifest::validated_table_columns,
};

#[derive(Default)]
pub(crate) struct BillLineIndex {
    memos: BTreeMap<(u64, u16), Option<String>>,
}

impl BillLineIndex {
    pub(crate) fn from_scan(
        scan: &EnterpriseTableStoreScan,
        tables: &MaterializedSysTableCollection,
        columns: &[SysColumn],
    ) -> Self {
        let table = Enterprise24AccountingTable::BillLine.id();
        let Some(groups) = scan.table_candidate_groups.get(&table) else {
            return Self::default();
        };
        if tables.require_unambiguous_tables(&[table]).is_err()
            || scan
                .table_id_conflicts
                .iter()
                .any(|group| group.table_ids.contains(&table))
        {
            return Self::default();
        }
        if validated_table_columns(columns, table).is_err() {
            return Self::default();
        }
        Self::from_groups(groups)
    }

    fn from_groups(groups: &[EnterpriseTablePageCandidateGroup]) -> Self {
        let mut index = Self::default();
        for group in groups {
            let Some((first, rest)) = group.candidates.split_first() else {
                continue;
            };
            let page = first.table_page();
            for slot in 0..page.record_count() {
                let Ok(record) = page.record(slot) else {
                    continue;
                };
                let Some(memo) = decode_bill_line_memo(record.bytes()) else {
                    continue;
                };
                // Financial equivalence permits different opaque bytes. A
                // missing slot or unreadable field in any candidate is not
                // evidence of a blank, even if the other candidate decoded.
                let agreed = rest.iter().all(|candidate| {
                    candidate
                        .table_page()
                        .record(slot)
                        .ok()
                        .is_some_and(|other| {
                            other.bytes() == record.bytes()
                                || decode_bill_line_memo(other.bytes()).as_ref() == Some(&memo)
                        })
                });
                if agreed {
                    index.memos.insert((group.raw_page_number, slot), memo);
                }
            }
        }
        index
    }

    /// Outer None is unavailable or conflicting evidence. Inner None is an
    /// agreed absent field and is the only case eligible for header fallback.
    pub(crate) fn memo(&self, page: u64, slot: u16) -> Option<Option<&str>> {
        self.memos.get(&(page, slot)).map(Option::as_deref)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        EnterpriseMaterializedTablePage, EnterprisePageTransformKey, MaterializedBillPostingRow,
        bill_line_details::synthetic_bill_line_with_memo,
        enterprise_table_scan::tests::{page, raw},
        materialize_enterprise_table_page_candidates_with_key,
    };

    fn candidate(row: Option<&[u8]>) -> EnterpriseMaterializedTablePage {
        let mut materialized = page(
            1,
            Enterprise24AccountingTable::BillLine.id(),
            &[row.map(|_| 0x40)],
        );
        if let Some(bytes) = row {
            materialized[0x40..0x40 + bytes.len()].copy_from_slice(bytes);
        }
        materialize_enterprise_table_page_candidates_with_key(
            &raw(materialized, 0x019f_5a01),
            1,
            EnterprisePageTransformKey::from_high_word(0x019f),
        )
        .unwrap()
        .remove(0)
    }

    #[test]
    fn financially_equivalent_bill_candidates_must_agree_on_the_line_memo() {
        let first = synthetic_bill_line_with_memo(Some(b"First memo"));
        let other = synthetic_bill_line_with_memo(Some(b"Other memo"));
        let absent = synthetic_bill_line_with_memo(None);
        assert_eq!(
            MaterializedBillPostingRow::parse(&first).unwrap(),
            MaterializedBillPostingRow::parse(&other).unwrap()
        );
        let memo = |a: Option<&[u8]>, b: Option<&[u8]>| {
            let group = EnterpriseTablePageCandidateGroup {
                raw_page_number: 1,
                candidates: vec![candidate(a), candidate(b)],
                directory_counts: Vec::new(),
            };
            let index = BillLineIndex::from_groups(&[group]);
            index.memo(1, 0).map(|value| value.map(str::to_owned))
        };
        assert_eq!(
            memo(Some(&first), Some(&first)),
            Some(Some("First memo".into()))
        );
        assert_eq!(memo(Some(&absent), Some(&absent)), Some(None));
        assert_eq!(memo(Some(&first), Some(&other)), None);
        assert_eq!(memo(Some(&other), Some(&first)), None);
        assert_eq!(memo(Some(&first), Some(&absent)), None);
        assert_eq!(memo(Some(&absent), None), None);
        assert_eq!(memo(None, Some(&absent)), None);
    }
}
