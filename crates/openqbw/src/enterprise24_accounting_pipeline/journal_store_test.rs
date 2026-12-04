use super::*;
use crate::enterprise_table_scan::tests::{page, raw};
use crate::{
    CatalogCoverageAttestation, CatalogDefaultAttestation, CatalogDefaultEnvelope,
    MaterializedSysColumnCollection, adapt_complete_schema,
};
use crate::{
    EnterprisePageTransformKey, collect_materialized_syscolumns, collect_materialized_systables,
    scan_enterprise_table_store,
};
use opensqlany::{MATERIALIZED_TABLE_PAGE_LEN, PageStore};

pub(super) fn append_row(bytes: &mut Vec<u8>, table: u32, row: &[u8]) {
    append_page(bytes, table, &[row]);
}

pub(super) fn append_page(bytes: &mut Vec<u8>, table: u32, rows: &[&[u8]]) {
    let page_number = (bytes.len() / MATERIALIZED_TABLE_PAGE_LEN) as u32;
    let mut start = 0x60;
    let mut slots = Vec::new();
    for row in rows {
        slots.push(Some(start as u16));
        start += row.len();
    }
    assert!(start < 0xff0);
    let mut materialized = page(page_number, table, &slots);
    for (row, slot) in rows.iter().zip(slots) {
        let start = usize::from(slot.unwrap());
        materialized[start..start + row.len()].copy_from_slice(row);
    }
    bytes.extend(raw(materialized, 0x019f_5a00 + page_number));
}

pub(super) fn append_table(bytes: &mut Vec<u8>, table: u32, name: &str, row_count: u32) {
    let mut row = crate::systable::tests::synth_row(table, table.into(), 0, [1, 2, 3, 4], name);
    row[10..18].copy_from_slice(&u64::from(row_count).to_le_bytes());
    row[22..26].copy_from_slice(&row_count.to_le_bytes());
    append_row(bytes, 1, &row);
}

pub(super) fn append_columns(bytes: &mut Vec<u8>, catalog: &str, table_id: u32) {
    // The complete column shapes exercise the production schema allowlists.
    // Only schema defaults and generic column definitions are needed.
    let mut rows = Vec::new();
    for fields in catalog.lines().skip(1) {
        let fields: [&str; 8] = fields
            .split_whitespace()
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let [table, ordinal, name, domain, width, scale, nulls, default] = fields;
        let table = table.parse::<u32>().unwrap();
        if table != table_id {
            continue;
        }
        let mut row = crate::syscolumn::tests::synth_row(
            name,
            table,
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
        rows.push(row);
    }
    for group in rows.chunks(12) {
        let records = group.iter().map(Vec::as_slice).collect::<Vec<_>>();
        append_page(bytes, 2, &records);
    }
}

pub(super) fn schema_for(
    table: Enterprise24AccountingTable,
    catalog: &MaterializedSysColumnCollection,
) -> RowSchema {
    let count =
        crate::enterprise24_schema_manifest::validated_table_columns(&catalog.columns, table.id())
            .unwrap()
            .len() as u32;
    let columns = catalog
        .complete_materialized_schema_columns(table.id(), count)
        .unwrap();
    let defaults = columns
        .iter()
        .filter(|col| col.row_flags != 0)
        .map(|col| CatalogDefaultEnvelope {
            column_id: col.column_id,
            row_flags: col.row_flags,
            post_name_bytes: &col.post_name_bytes,
        })
        .collect::<Vec<_>>();
    let policy = enterprise24_r21_partial_table_policy(table).unwrap();
    adapt_complete_schema(
        &columns,
        CatalogCoverageAttestation::new(table.id(), count).unwrap(),
        policy.storage.unwrap(),
        CatalogDefaultAttestation {
            envelopes: &defaults,
        },
    )
    .unwrap()
}

#[test]
fn store_catalog_and_scan_resolve_vendor_and_absent_journal_text() {
    let mut bytes = vec![0; MATERIALIZED_TABLE_PAGE_LEN];
    for (table, name) in [
        (3144, "abmc_vendor_user"),
        (3076, "abmc_general_journal_header"),
    ] {
        append_table(&mut bytes, table, name, 1);
        append_columns(&mut bytes, include_str!("journal_catalog.txt"), table);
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
        crate::GeneralJournalMetadata::from_store(&store, key, &scan, &tables, &columns.columns);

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
