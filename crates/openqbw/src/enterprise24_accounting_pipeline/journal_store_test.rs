use super::*;
use crate::enterprise_table_scan::tests::{page, raw};
use crate::{
    EnterprisePageTransformKey, collect_materialized_syscolumns, collect_materialized_systables,
    scan_enterprise_table_store,
};
use opensqlany::{MATERIALIZED_TABLE_PAGE_LEN, PageStore};

/// Each catalog or application row occupies its own synthetic page.
fn append_row(bytes: &mut Vec<u8>, table: u32, row: &[u8]) {
    let page_number = (bytes.len() / MATERIALIZED_TABLE_PAGE_LEN) as u32;
    let mut materialized = page(page_number, table, &[Some(0x40)]);
    materialized[0x40..0x40 + row.len()].copy_from_slice(row);
    bytes.extend(raw(materialized, 0x019f_5a00 + page_number));
}

#[test]
fn store_catalog_and_scan_resolve_vendor_and_absent_journal_text() {
    let mut bytes = vec![0; MATERIALIZED_TABLE_PAGE_LEN];
    for (table, name) in [
        (3144, "abmc_vendor_user"),
        (3076, "abmc_general_journal_header"),
    ] {
        let mut row = crate::systable::tests::synth_row(table, table.into(), 0, [1, 2, 3, 4], name);
        row[10..18].copy_from_slice(&1_u64.to_le_bytes());
        row[22..26].copy_from_slice(&1_u32.to_le_bytes());
        append_row(&mut bytes, 1, &row);
    }
    // The complete column shapes exercise the production schema allowlists.
    // Only schema defaults and generic column definitions are needed.
    for fields in include_str!("journal_catalog.txt").lines().skip(1) {
        let fields: [&str; 8] = fields
            .split_whitespace()
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let [table, ordinal, name, domain, width, scale, nulls, default] = fields;
        let mut row = crate::syscolumn::tests::synth_row(
            name,
            table.parse().unwrap(),
            ordinal.parse().unwrap(),
            domain.parse().unwrap(),
            nulls.as_bytes()[0],
            width.parse().unwrap(),
            scale.parse().unwrap(),
            1,
        );
        if default != "-" {
            let mut envelope = vec![default.len() as u8];
            envelope.extend_from_slice(default.as_bytes());
            row = crate::syscolumn::tests::with_post_name_bytes(row, &envelope);
            row = crate::syscolumn::tests::with_flags(row, 0x80);
        }
        append_row(&mut bytes, 2, &row);
    }
    append_row(
        &mut bytes,
        3144,
        &crate::journal_names::tests::sample_vendor(7, b"Synthetic supplier"),
    );
    append_row(
        &mut bytes,
        3076,
        &crate::journal_documents::tests::sample(Some(b"SYN-01"), 0),
    );
    let date = crate::MaterializedPostingDate::from_ymd(2000, 2, 29)
        .unwrap()
        .raw_bits();
    let line = crate::materialized_general_journal_posting::synthetic_journal_detail_line(
        202,
        200,
        11,
        date,
        None,
        None,
        Some(7),
        &[0, 0x81],
    );
    let line_table = Enterprise24AccountingTable::GeneralJournalLine;
    append_row(&mut bytes, line_table.id(), &line);
    let store = PageStore::from_bytes(bytes).unwrap();
    let key = EnterprisePageTransformKey::from_high_word(0x019f);
    let scan = scan_enterprise_table_store(&store, key).unwrap();
    let tables = collect_materialized_systables(&store, key).unwrap();
    let columns = collect_materialized_syscolumns(&store, key).unwrap();
    let metadata =
        GeneralJournalMetadata::from_store(&store, key, &scan, &tables, &columns.columns);

    let accounts = BTreeMap::from([(11, AccountId::new("sample-account").unwrap())]);
    let mut checked = 0;
    assert!(scan.visit_consensus_records(line_table.id(), |bytes| {
        let record = Enterprise24PartialRecord {
            raw_page_number: 1,
            record_id: 0,
            bytes: bytes.to_vec(),
            partial: super::tests::partial(1),
        };
        let adaptation = EnterprisePostingAdaptation::Excluded(
            EnterprisePostingExclusion::CanonicalZeroAmount {
                target_id: 202,
                transaction_id: 200,
                account_id: 11,
                transaction_date: crate::MaterializedPostingDate::from_raw_bits(date)
                    .unwrap()
                    .accounting_date(),
                transaction_type: crate::EnterprisePostingTransactionType::GeneralJournal,
            },
        );
        let mut disposition = normalized_disposition(
            line_table,
            &record,
            adaptation,
            &accounts,
            "synthetic-decoder",
        )
        .unwrap();
        let mut diagnostics = Enterprise24AccountingCoverageDiagnostics::default();
        enrich_journal_disposition(&mut disposition, bytes, &metadata, &mut diagnostics);
        let PostingDisposition::Excluded(exclusion) = disposition else {
            panic!("expected a zero line")
        };
        let row = exclusion.zero_activity().unwrap();
        assert_eq!(row.name.as_deref(), Some("Synthetic supplier"));
        assert_eq!(row.document_number.as_deref(), Some("SYN-01"));
        assert_eq!(row.memo.as_deref().unwrap(), "X".repeat(130));
        assert_eq!(diagnostics.journal_names_unresolved, 0);
        assert_eq!(diagnostics.journal_details_unavailable, 0);
        checked += 1;
    }));
    assert_eq!(checked, 1);
}
