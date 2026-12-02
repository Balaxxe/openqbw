use super::journal_store_test::{append_columns, append_row, append_table};
use super::*;
use crate::EnterprisePostingTransactionType as Kind;
use crate::{
    EnterprisePageTransformKey, collect_materialized_syscolumns, collect_materialized_systables,
    scan_enterprise_table_store,
};
use opensqlany::{MATERIALIZED_TABLE_PAGE_LEN, PageStore};

#[test]
fn scanned_bill_and_payment_metadata_reaches_monetary_and_zero_postings() {
    let mut bytes = vec![0; MATERIALIZED_TABLE_PAGE_LEN];
    let catalog = include_str!("bill_catalog.txt");
    for (table, name, rows, columns) in [
        (3038, "abmc_bill_check_header", 1, catalog),
        (3040, "abmc_bill_header", 2, catalog),
        (3042, "abmc_bill_lineitem", 4, catalog),
        (
            3144,
            "abmc_vendor_user",
            1,
            include_str!("journal_catalog.txt"),
        ),
    ] {
        append_table(&mut bytes, table, name, rows);
        append_columns(&mut bytes, columns, table);
    }
    append_row(
        &mut bytes,
        3144,
        &crate::journal_names::tests::sample_vendor(7, b"Synthetic supplier"),
    );
    let date_raw = 194_516_640;
    let bill_header = crate::bill_documents::tests::sample_header;
    append_row(
        &mut bytes,
        3040,
        &bill_header(
            Kind::Bill,
            100,
            date_raw,
            Some(7),
            Some(b"0009"),
            Some(b"Bill default"),
        ),
    );
    append_row(
        &mut bytes,
        3040,
        &bill_header(
            Kind::VendorCredit,
            200,
            date_raw,
            None,
            None,
            Some(b"Credit default"),
        ),
    );
    // The same master and date in the payment family must select the payment header.
    append_row(
        &mut bytes,
        3038,
        &bill_header(
            Kind::BillPaymentCheck,
            100,
            date_raw,
            Some(7),
            Some(b"0003"),
            Some(b"Payment reference"),
        ),
    );
    for (target, master, view, memo) in [
        (
            101_u32,
            100_u32,
            9_u16,
            Some(b"Split description".as_slice()),
        ),
        (102, 100, 9, None),
        (103, 100, 9, Some(b"".as_slice())),
        (201, 200, 12, Some(b"Credit description".as_slice())),
    ] {
        let amount = if view == 12 {
            [1, 0x3f, 7]
        } else {
            [1, 0xbf, 7]
        };
        let mut row = crate::bill_line_details::synthetic_bill_line(memo, &amount);
        row[12..16].copy_from_slice(&target.to_le_bytes());
        row[16..20].copy_from_slice(&master.to_le_bytes());
        row[20..24].copy_from_slice(&11_u32.to_le_bytes());
        row[24..28].copy_from_slice(&date_raw.to_le_bytes());
        row[28..30].copy_from_slice(&view.to_le_bytes());
        append_row(&mut bytes, 3042, &row);
    }

    let store = PageStore::from_bytes(bytes).unwrap();
    let key = EnterprisePageTransformKey::from_high_word(0x019f);
    let scan = scan_enterprise_table_store(&store, key).unwrap();
    let tables = collect_materialized_systables(&store, key).unwrap();
    let columns = collect_materialized_syscolumns(&store, key).unwrap();
    let metadata = PostingMetadata::from_store(&store, key, &scan, &tables, &columns.columns);
    let accounts = BTreeMap::from([(11, AccountId::new("sample-account").unwrap())]);
    let mut diagnostics = Enterprise24AccountingCoverageDiagnostics::default();
    let table = Enterprise24AccountingTable::BillLine;
    let rows = collect_enterprise24_bill_table_rows(
        &scan.for_table(table.id()).unwrap(),
        tables.table(table.id()).unwrap().into(),
    )
    .unwrap();
    assert_eq!(rows.records.len(), 4);
    let mut seen = BTreeSet::new();
    for record in rows.records {
        let row = MaterializedBillPostingRow::parse(&record.bytes).unwrap();
        let target = row.target_record_number();
        assert!(seen.insert(target));
        let adaptation = adapt_materialized_bill_posting_row(&row).unwrap();
        let disposition = normalized_bill_disposition(
            table,
            &record,
            adaptation,
            &accounts,
            "synthetic-decoder",
            &metadata,
            &mut diagnostics,
        )
        .unwrap();
        let PostingDisposition::Posting(posting) = disposition else {
            panic!("expected a monetary line for target {target}")
        };
        assert_eq!(posting.signed_minor_units, row.signed_cents());
        let (kind, name, number, memo) = match target {
            101 => (
                Kind::Bill,
                Some("Synthetic supplier"),
                Some("0009"),
                Some("Split description"),
            ),
            102 => (
                Kind::Bill,
                Some("Synthetic supplier"),
                Some("0009"),
                Some("Bill default"),
            ),
            103 => (
                Kind::Bill,
                Some("Synthetic supplier"),
                Some("0009"),
                Some(""),
            ),
            201 => (Kind::VendorCredit, None, None, Some("Credit description")),
            _ => panic!("unexpected synthetic target {target}"),
        };
        assert_eq!(
            posting.transaction_type.as_deref(),
            Some(kind.source_label())
        );
        assert_eq!(posting.name.as_deref(), name);
        assert_eq!(posting.document_number.as_deref(), number);
        assert_eq!(posting.memo.as_deref(), memo);
    }

    // The shared synthetic decoded prefix exercises the same named fields the
    // payment adapter consumes. Its descriptive fields come from the scanned header.
    let table = Enterprise24AccountingTable::BillPaymentCheckLine;
    let payment = super::tests::schema_check_record(104, 100, 11, true);
    let adaptation = adapt_enterprise_posting_row_partial(
        table,
        &super::tests::deposit_schema(),
        &payment.partial,
    )
    .unwrap();
    let disposition = normalized_bill_disposition(
        table,
        &payment,
        adaptation,
        &accounts,
        "synthetic-decoder",
        &metadata,
        &mut diagnostics,
    )
    .unwrap();
    let PostingDisposition::Excluded(exclusion) = disposition else {
        panic!("expected canonical zero payment activity")
    };
    let activity = exclusion.zero_activity().unwrap();
    assert_eq!(
        activity.transaction_type.as_deref(),
        Some(Kind::BillPaymentCheck.source_label())
    );
    assert_eq!(activity.name.as_deref(), Some("Synthetic supplier"));
    assert_eq!(activity.document_number.as_deref(), Some("0003"));
    assert_eq!(activity.memo.as_deref(), Some("Payment reference"));
    assert_eq!(diagnostics.bill_names_unresolved, 0);
    assert_eq!(diagnostics.bill_details_unavailable, 0);
}

#[test]
fn payment_header_forwarding_alias_requires_a_present_same_table_target() {
    use crate::bill_documents::{BillHeaderIndex, tests::sample_header};

    let date = crate::MaterializedPostingDate::from_ymd(2001, 1, 2).unwrap();
    let mut base = vec![0; MATERIALIZED_TABLE_PAGE_LEN];
    for (id, name) in [(3038, "abmc_bill_check_header"), (3040, "abmc_bill_header")] {
        append_table(&mut base, id, name, 1);
        append_columns(&mut base, include_str!("bill_catalog.txt"), id);
    }
    let bill_page = u32::try_from(base.len() / MATERIALIZED_TABLE_PAGE_LEN).unwrap();
    append_row(
        &mut base,
        3040,
        &sample_header(
            Kind::Bill,
            100,
            date.raw_bits(),
            Some(8),
            Some(b"0008"),
            None,
        ),
    );
    let payment_page = u32::try_from(base.len() / MATERIALIZED_TABLE_PAGE_LEN).unwrap();
    let payment = sample_header(
        Kind::BillPaymentCheck,
        100,
        date.raw_bits(),
        Some(7),
        Some(b"0003"),
        None,
    );
    for (page, slot, valid) in [
        (payment_page, 0_u16, true),
        (payment_page, 2, false),
        (bill_page, 0, false),
    ] {
        let mut bytes = base.clone();
        let mut alias = vec![9, 0, 0x44];
        alias.extend(page.to_le_bytes());
        alias.extend(slot.to_le_bytes());
        // Two physical slots, but the catalog records one logical payment header.
        super::journal_store_test::append_page(&mut bytes, 3038, &[&payment, &alias]);
        let store = PageStore::from_bytes(bytes).unwrap();
        let key = EnterprisePageTransformKey::from_high_word(0x019f);
        let scan = scan_enterprise_table_store(&store, key).unwrap();
        let tables = collect_materialized_systables(&store, key).unwrap();
        let columns = collect_materialized_syscolumns(&store, key).unwrap();
        let index = BillHeaderIndex::from_scan(&scan, &tables, &columns.columns);
        let header = index.lookup(Kind::BillPaymentCheck, 100, date.accounting_date());
        assert_eq!(
            header.map(|h| (h.vendor_id, h.document_number())),
            valid.then_some((Some(7), Some(Some("0003")))),
            "forwarding destination ({page}, {slot})"
        );
        let bill = index
            .lookup(Kind::Bill, 100, date.accounting_date())
            .unwrap();
        assert_eq!(bill.document_number(), Some(Some("0008")));
    }
}
