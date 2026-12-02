use super::journal_store_test::{append_columns, append_row, append_table};
use super::*;
use crate::{
    CatalogCoverageAttestation, CatalogDefaultAttestation, CatalogDefaultEnvelope,
    EnterprisePageTransformKey, EnterpriseTableStoreScan, JournalNameKind, MaterializedPostingDate,
    MaterializedSysColumnCollection, MaterializedSysTableCollection, adapt_complete_schema,
    collect_materialized_syscolumns, collect_materialized_systables, scan_enterprise_table_store,
};
use opensqlany::{MATERIALIZED_TABLE_PAGE_LEN, PageStore};

/// Decode the synthetic application rows under the same named-column policy used in the report.
fn collect_rows(
    table: Enterprise24AccountingTable,
    scan: &EnterpriseTableStoreScan,
    tables: &MaterializedSysTableCollection,
    catalog: &MaterializedSysColumnCollection,
) -> (RowSchema, Enterprise24PartialTableRows) {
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
    let schema = adapt_complete_schema(
        &columns,
        CatalogCoverageAttestation::new(table.id(), count).unwrap(),
        policy.storage.unwrap(),
        CatalogDefaultAttestation {
            envelopes: &defaults,
        },
    )
    .unwrap();
    let scan = scan.for_table(table.id()).unwrap();
    let expectation = tables.table(table.id()).unwrap().into();
    let rows = if table == Enterprise24AccountingTable::CheckLine {
        collect_enterprise24_check_prefix_table_rows(&scan, &schema, expectation)
    } else {
        collect_enterprise24_partial_table_rows(&scan, policy, &schema, expectation)
    }
    .unwrap();
    assert!(rows.coverage.is_complete(), "{:?}", rows.coverage);
    (schema, rows)
}

type Fields = (
    Option<&'static str>,
    Option<&'static str>,
    Option<&'static str>,
);

fn verify_bank_rows(
    table: Enterprise24AccountingTable,
    headers: &[Vec<u8>],
    lines: &[Vec<u8>],
    expected: &[(u32, i64, Fields)],
) {
    let mut bytes = vec![0; MATERIALIZED_TABLE_PAGE_LEN];
    let catalog = include_str!("bank_catalog.txt");
    let is_check = table == Enterprise24AccountingTable::CheckLine;
    let name = if is_check {
        "abmc_check_lineitem"
    } else {
        "abmc_deposit_lineitem"
    };
    append_table(&mut bytes, table.id(), name, lines.len() as u32);
    append_columns(&mut bytes, catalog, table.id());
    if !headers.is_empty() {
        append_table(&mut bytes, 3045, "abmc_check_header", headers.len() as u32);
        append_columns(&mut bytes, catalog, 3045);
        for header in headers {
            append_row(&mut bytes, 3045, header);
        }
    }
    append_table(&mut bytes, 3144, "abmc_vendor_user", 3);
    append_columns(&mut bytes, include_str!("journal_catalog.txt"), 3144);
    for (id, label) in [
        (7, b"Sample payee".as_slice()),
        (8, b"Sample receipt".as_slice()),
        (9, b"Header supplier".as_slice()),
    ] {
        append_row(
            &mut bytes,
            3144,
            &crate::journal_names::tests::sample_vendor(id, label),
        );
    }
    for line in lines {
        append_row(&mut bytes, table.id(), line);
    }
    let store = PageStore::from_bytes(bytes).unwrap();
    let key = EnterprisePageTransformKey::from_high_word(0x019f);
    let scan = scan_enterprise_table_store(&store, key).unwrap();
    let tables = collect_materialized_systables(&store, key).unwrap();
    let catalog = collect_materialized_syscolumns(&store, key).unwrap();
    let metadata = PostingMetadata::from_store(&store, key, &scan, &tables, &catalog.columns);
    let (schema, rows) = collect_rows(table, &scan, &tables, &catalog);
    let accounts = BTreeMap::from([
        (11, AccountId::new("bank").unwrap()),
        (12, AccountId::new("split").unwrap()),
    ]);
    let dispositions = if is_check {
        try_materialized_check_dispositions(&rows, &schema, &accounts).unwrap()
    } else {
        let structural = deposit_nonposting_header_record_ids(&rows.records, &schema).unwrap();
        validate_partial_zero_families(table, &rows.records, &schema, &structural).unwrap();
        validate_deposit_master_balances(&rows.records, &schema, &structural).unwrap();
        rows.records
            .iter()
            .map(|r| {
                let adaptation =
                    adapt_enterprise_posting_row_partial(table, &schema, &r.partial).unwrap();
                normalized_disposition(table, r, adaptation, &accounts, rows.policy.version)
                    .unwrap()
            })
            .collect()
    };
    assert_eq!(rows.records.len(), lines.len());
    assert_eq!(dispositions.len(), lines.len());
    let mut expected = expected.iter();
    let mut diagnostics = Enterprise24AccountingCoverageDiagnostics::default();
    for (record, mut disposition) in rows.records.iter().zip(dispositions) {
        let before = disposition.clone();
        enrich_bank_disposition(table, record, &mut disposition, &metadata, &mut diagnostics);
        if let PostingDisposition::Excluded(exclusion) = &disposition
            && exclusion.zero_activity().is_none()
        {
            assert!(MaterializedCheckVoidCompanionCarrier::parse(&record.bytes).is_ok());
            assert_eq!(exclusion.reason(), PostingExclusionReason::SourceOrLinkRow);
            assert_eq!(disposition, before);
            continue;
        }
        let &(target, cents, fields) = expected.next().expect("unexpected reportable posting");
        let (id, amount, party, number, memo) = match &mut disposition {
            PostingDisposition::Posting(p) => (
                &p.id,
                p.signed_minor_units,
                p.name.take(),
                p.document_number.take(),
                p.memo.take(),
            ),
            PostingDisposition::Excluded(e) => {
                let p = e
                    .zero_activity_mut()
                    .expect("expected a reportable zero posting");
                (
                    &p.id,
                    0,
                    p.name.take(),
                    p.document_number.take(),
                    p.memo.take(),
                )
            }
        };
        assert_eq!(
            id.as_str(),
            format!("enterprise24-line-{}-{target}", table.id())
        );
        assert_eq!(amount, cents);
        assert_eq!(
            (party.as_deref(), number.as_deref(), memo.as_deref()),
            fields,
            "target {target}"
        );
        assert_eq!(
            disposition, before,
            "metadata changed financial identity, amount or provenance"
        );
    }
    assert!(expected.next().is_none(), "a reportable posting is missing");
    assert_eq!(diagnostics.bank_names_unresolved, 0);
    assert_eq!(diagnostics.bank_details_unavailable, 0);
}

#[test]
fn deposit_display_fields_belong_to_each_scanned_bank_or_split_line() {
    use crate::deposit_line_details::synthetic_deposit_line as line;
    let receipt = Some((JournalNameKind::Vendor, 8));
    let lines = [
        line(
            301,
            300,
            11,
            true,
            None,
            None,
            Some(b"Bank deposit"),
            &[1, 0xbf, 7],
        ),
        line(
            302,
            300,
            12,
            false,
            receipt,
            Some(b"0006"),
            Some(b"Split receipt"),
            &[1, 0x3f, 7],
        ),
        line(401, 400, 11, true, None, None, None, &[0, 0x81]),
        line(
            402,
            400,
            12,
            false,
            receipt,
            Some(b"0000"),
            None,
            &[0, 0x81],
        ),
    ];
    verify_bank_rows(
        Enterprise24AccountingTable::DepositLine,
        &[],
        &lines,
        &[
            (301, 7, (None, None, Some("Bank deposit"))),
            (
                302,
                -7,
                (Some("Sample receipt"), Some("0006"), Some("Split receipt")),
            ),
            (401, 0, (None, None, None)),
            (402, 0, (Some("Sample receipt"), Some("0000"), None)),
        ],
    );
}

#[test]
fn checks_resolve_each_line_vendor_and_use_the_header_document_number() {
    use crate::check_documents::tests::{sample_header, sample_line, sample_line_with_vendor};
    let date = MaterializedPostingDate::from_ymd(2002, 3, 4)
        .unwrap()
        .raw_bits();
    let headers = [
        sample_header(
            100,
            date,
            Some((JournalNameKind::Vendor, 9)),
            Some(b"0007"),
            Some(b"Header note"),
        ),
        sample_header(200, date, None, None, Some(b"Zero check")),
    ];
    let lines = [
        sample_line(100, 101, 11, date, &[1, 0x3f, 7], None, true),
        sample_line_with_vendor(
            100,
            102,
            12,
            date,
            &[1, 0xbf, 7],
            Some(b"Expense detail"),
            false,
            8,
        ),
        sample_line(200, 201, 11, date, &[0, 0x81], Some(b""), true),
        sample_line_with_vendor(200, 202, 12, date, &[0, 0x81], None, false, 8),
        super::tests::check_companion_record(
            203,
            200,
            crate::MATERIALIZED_CHECK_VOID_COMPANION_LEN,
        )
        .bytes,
    ];
    verify_bank_rows(
        Enterprise24AccountingTable::CheckLine,
        &headers,
        &lines,
        &[
            (
                101,
                -7,
                (Some("Sample payee"), Some("0007"), Some("Header note")),
            ),
            (
                102,
                7,
                (Some("Sample receipt"), Some("0007"), Some("Expense detail")),
            ),
            (201, 0, (Some("Sample payee"), None, Some(""))),
            (202, 0, (Some("Sample receipt"), None, Some("Zero check"))),
        ],
    );
}
