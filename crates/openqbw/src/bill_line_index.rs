//! Bill-line memos bound to a physical slot in one snapshot's selected scan.

use std::collections::BTreeMap;

use crate::{
    Enterprise24AccountingTable, EnterpriseTablePageCandidateGroup, EnterpriseTableStoreScan,
    MaterializedSysTableCollection, SysColumn, bill_line_details::decode_bill_line_memo,
    enterprise_table_scan::collect_consensus_slot_fields,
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
        let Some((groups, _)) =
            scan.attested_line_table(Enterprise24AccountingTable::BillLine, tables, columns)
        else {
            return Self::default();
        };
        Self::from_groups(groups)
    }

    fn from_groups(groups: &[EnterpriseTablePageCandidateGroup]) -> Self {
        Self {
            memos: collect_consensus_slot_fields(groups, decode_bill_line_memo, |first, other| {
                *first == other
            }),
        }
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
        MaterializedBillPostingRow, bill_line_details::synthetic_bill_line_with_memo,
        enterprise_table_scan::tests::single_slot_candidate,
    };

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
                candidates: vec![
                    single_slot_candidate(Enterprise24AccountingTable::BillLine.id(), a),
                    single_slot_candidate(Enterprise24AccountingTable::BillLine.id(), b),
                ],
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
