use super::journal_store_test::{append_columns, append_row, append_table, schema_for};
use super::*;
use crate::bill_memo_carrier::synthetic_terminal_bill_memo as line;
use crate::{
    Account, AccountType, EnterprisePageTransformKey, EnterprisePostingTransactionType,
    LedgerCompleteness, MaterializedPostingDate, collect_materialized_syscolumns,
    collect_materialized_systables, scan_enterprise_table_store,
};
use opensqlany::{MATERIALIZED_TABLE_PAGE_LEN, PageStore};

const MASTER: u32 = 300;
const SOURCE: u32 = 301;
const SPLIT: u32 = 302;
const END: u32 = 303;
const PAYABLE: u32 = 11;
const EXPENSE: u32 = 12;
const DEBIT: &[u8] = &[1, 0xbf, 7];
const CREDIT: &[u8] = &[1, 0x3f, 7];
const ZERO: &[u8] = &[0, 0x81];

fn date() -> MaterializedPostingDate {
    MaterializedPostingDate::from_ymd(2002, 3, 4).unwrap()
}
fn header(master: u32, source: u32, raw_date: u32) -> Vec<u8> {
    let mut header = crate::bill_documents::tests::sample_header(
        EnterprisePostingTransactionType::Bill,
        master,
        raw_date,
        Some(17),
        Some(b"0042"),
        None,
    );
    header[11..15].copy_from_slice(&source.to_le_bytes());
    header
}
fn leg(is_source: bool, next: u32, amount: &[u8]) -> Vec<u8> {
    let (id, account, other, order) = if is_source {
        (SOURCE, PAYABLE, EXPENSE, 0_u32)
    } else {
        (SPLIT, EXPENSE, PAYABLE, 1_u32)
    };
    line(&[
        (1, Some(&id.to_le_bytes())),
        (3, Some(&account.to_le_bytes())),
        (11, Some(&next.to_le_bytes())),
        (14, Some(&other.to_le_bytes())),
        (25, Some(amount)),
        (26, Some(&[u8::from(is_source)])),
        (62, None),
        (63, Some(amount)),
        (64, Some(amount)),
        (77, Some(amount)),
        (85, Some(&order.to_le_bytes())),
    ])
}
fn collect(
    rows: &[Vec<u8>],
    headers: &[Vec<u8>],
) -> Result<Enterprise24PartialTableRows, Enterprise24AccountingPipelineError> {
    collect_with_alternate_tail(rows, headers, None)
}

fn collect_with_alternate_tail(
    rows: &[Vec<u8>],
    headers: &[Vec<u8>],
    alternate: Option<Vec<u8>>,
) -> Result<Enterprise24PartialTableRows, Enterprise24AccountingPipelineError> {
    let table = Enterprise24AccountingTable::BillLine;
    let mut bytes = vec![0; MATERIALIZED_TABLE_PAGE_LEN];
    for (id, name, inputs) in [
        (table.id(), "abmc_bill_lineitem", rows),
        (3040, "abmc_bill_header", headers),
    ] {
        append_table(&mut bytes, id, name, inputs.len() as u32);
        append_columns(&mut bytes, include_str!("bill_catalog.txt"), id);
        for record in inputs {
            append_row(&mut bytes, id, record);
        }
    }
    let store = PageStore::from_bytes(bytes).unwrap();
    let key = EnterprisePageTransformKey::from_high_word(0x019f);
    let mut scan = scan_enterprise_table_store(&store, key).unwrap();
    if let Some(record) = alternate {
        let group = scan
            .table_candidate_groups
            .get_mut(&table.id())
            .unwrap()
            .last_mut()
            .unwrap();
        let candidate = super::tests::accounting_coverage_page(
            group.raw_page_number as u32,
            table.id(),
            &[record],
        );
        group.candidates.extend(candidate.candidates);
    }
    let tables = collect_materialized_systables(&store, key).unwrap();
    let catalog = collect_materialized_syscolumns(&store, key).unwrap();
    let metadata = PostingMetadata::from_store(&store, key, &scan, &tables, &catalog.columns);
    let schema = schema_for(table, &catalog);
    let lines = scan.for_table(table.id()).unwrap();
    let heads = scan.for_table(3040).unwrap();
    let expectation = tables.table(table.id()).unwrap().into();
    let bare = collect_enterprise24_bill_table_rows_with_context(
        &lines,
        &schema,
        &BTreeSet::from([MASTER]),
        expectation,
    )
    .unwrap();
    assert!(
        !bare.coverage.is_complete(),
        "a bare master ID cannot authorize an accountless memo split"
    );
    metadata.collect_bill_table_rows_with_headers(&lines, &schema, &heads, expectation)
}

#[test]
fn memo_terminal_is_counted_in_coverage_and_absent_from_both_ledgers() {
    for next in [None, Some([0u8; 4].as_slice())] {
        let terminal = line(&[(11, next)]);
        // Read the split first to ensure physical order does not select the source.
        let physical = [leg(false, END, DEBIT), terminal, leg(true, SPLIT, CREDIT)];
        let result = collect(&physical, &[header(MASTER, SOURCE, date().raw_bits())]).unwrap();
        assert!(result.coverage.is_complete(), "{:?}", result.coverage);
        assert_eq!(result.coverage.logical_non_row_carriers, 1);
        assert_eq!(result.coverage.resolved_records, 2);
        assert_eq!(result.records.len(), 2);
        let accounts = BTreeMap::from([
            (PAYABLE, AccountId::new("payable").unwrap()),
            (EXPENSE, AccountId::new("expense").unwrap()),
        ]);
        let postings = result
            .records
            .iter()
            .map(|r| {
                let parsed = MaterializedBillPostingRow::parse(&r.bytes).unwrap();
                let adaptation = adapt_materialized_bill_posting_row(&parsed).unwrap();
                let disposition = normalized_disposition(
                    result.policy.table,
                    r,
                    adaptation,
                    &accounts,
                    result.policy.version,
                )
                .unwrap();
                let PostingDisposition::Posting(posting) = disposition else {
                    panic!("expected a monetary Bill leg")
                };
                posting
            })
            .collect::<Vec<_>>();
        let chart = [
            Account::new(
                accounts[&PAYABLE].clone(),
                "Trade payable",
                AccountType::Liability,
                true,
            )
            .unwrap(),
            Account::new(
                accounts[&EXPENSE].clone(),
                "Synthetic expense",
                AccountType::Expense,
                true,
            )
            .unwrap(),
        ];
        let ledger = Ledger::new(chart, postings, LedgerCompleteness::Complete).unwrap();
        let end = date().accounting_date();
        let normal = ledger.general_ledger_as_of(end).unwrap();
        let (desktop, zero) = ledger.general_ledger_with_zero_activity_as_of(end).unwrap();
        assert!(zero.is_empty());
        assert_eq!(desktop, normal);
        assert_eq!(normal.entries.len(), 2);
        let table = Enterprise24AccountingTable::BillLine.id();
        let amounts: BTreeMap<_, _> = normal
            .entries
            .iter()
            .map(|e| {
                (
                    e.posting.id.as_str().to_owned(),
                    e.posting.signed_minor_units,
                )
            })
            .collect();
        assert_eq!(
            amounts,
            BTreeMap::from([
                (format!("enterprise24-line-{table}-{SOURCE}"), -7),
                (format!("enterprise24-line-{table}-{SPLIT}"), 7)
            ])
        );
    }
}

#[test]
fn memo_terminal_needs_a_complete_unique_balanced_posting_chain() {
    let src = leg(true, SPLIT, CREDIT);
    let split = leg(false, END, DEBIT);
    let end = line(&[]);
    let headers = [header(MASTER, SOURCE, date().raw_bits())];
    let cases = [
        ("missing source", vec![split.clone(), end.clone()]),
        (
            "source skips split",
            vec![leg(true, END, CREDIT), split.clone(), end.clone()],
        ),
        (
            "split misses terminal",
            vec![src.clone(), leg(false, 404, DEBIT), end.clone()],
        ),
        (
            "unbalanced amounts",
            vec![src.clone(), leg(false, END, &[1, 0xbf, 8]), end.clone()],
        ),
        (
            "one zero economic leg",
            vec![src.clone(), leg(false, END, ZERO), end.clone()],
        ),
        (
            "both economic legs encode zero with a digit",
            vec![
                leg(true, SPLIT, &[1, 0x3f, 0]),
                leg(false, END, &[1, 0xbf, 0]),
                end.clone(),
            ],
        ),
        (
            "reused posting identity",
            vec![
                src.clone(),
                split.clone(),
                line(&[(1, Some(&SPLIT.to_le_bytes()))]),
            ],
        ),
        (
            "duplicate terminal",
            vec![src.clone(), split.clone(), end.clone(), end.clone()],
        ),
        (
            "unrelated master",
            vec![
                src.clone(),
                split.clone(),
                line(&[(2, Some(&400u32.to_le_bytes()))]),
            ],
        ),
        (
            "wrong sibling account",
            vec![
                src.clone(),
                split.clone(),
                line(&[(14, Some(&EXPENSE.to_le_bytes()))]),
            ],
        ),
        (
            "terminal has an amount",
            vec![src.clone(), split.clone(), line(&[(25, Some(ZERO))])],
        ),
        (
            "terminal points onwards",
            vec![
                src.clone(),
                split.clone(),
                line(&[(11, Some(&404u32.to_le_bytes()))]),
            ],
        ),
    ];
    for (why, rows) in cases {
        let result = collect(&rows, &headers).unwrap();
        assert!(!result.coverage.is_complete(), "{why}");
        assert_eq!(result.coverage.logical_non_row_carriers, 0, "{why}");
    }
}

#[test]
fn memo_terminal_requires_matching_header_source_and_date() {
    let rows = [leg(true, SPLIT, CREDIT), leg(false, END, DEBIT), line(&[])];
    let other_date = MaterializedPostingDate::from_ymd(2002, 3, 5)
        .unwrap()
        .raw_bits();
    let head = header(MASTER, SOURCE, date().raw_bits());
    for headers in [
        vec![],
        vec![header(MASTER, SPLIT, date().raw_bits())],
        vec![header(MASTER, SOURCE, other_date)],
        vec![
            head.clone(),
            header(MASTER + 100, SOURCE, date().raw_bits()),
        ],
        vec![head.clone(), head],
    ] {
        match collect(&rows, &headers) {
            Ok(result) => {
                assert!(!result.coverage.is_complete());
                assert_eq!(result.coverage.logical_non_row_carriers, 0);
            }
            Err(Enterprise24AccountingPipelineError::BillHeaderWitnessResolutionFailed) => {}
            Err(error) => panic!("unexpected header failure: {error}"),
        }
    }
}

#[test]
fn no_other_master_may_point_into_the_memo_split_chain() {
    let unrelated = |from_source: bool, next: u32| {
        let mut row = leg(from_source, next, if from_source { CREDIT } else { DEBIT });
        let target = if from_source { 601u32 } else { 602u32 };
        row[12..16].copy_from_slice(&target.to_le_bytes());
        row[16..20].copy_from_slice(&600u32.to_le_bytes());
        row
    };
    let headers = [header(MASTER, SOURCE, date().raw_bits())];
    for (next, allowed) in [(602, true), (SOURCE, false), (SPLIT, false), (END, false)] {
        let rows = [
            leg(true, SPLIT, CREDIT),
            leg(false, END, DEBIT),
            line(&[]),
            unrelated(true, next),
            unrelated(false, 0),
        ];
        let result = collect(&rows, &headers).unwrap();
        assert_eq!(
            result.coverage.is_complete(),
            allowed,
            "unrelated link to {next}"
        );
        assert_eq!(result.coverage.logical_non_row_carriers, u64::from(allowed));
    }
}

#[test]
fn a_disputed_terminal_suffix_cannot_authorize_the_memo_split() {
    let headers = [header(MASTER, SOURCE, date().raw_bits())];
    let valid = line(&[]);
    for alternate in [line(&[(62, None)]), line(&[(63, Some(ZERO))])] {
        for (first, second) in [(&valid, &alternate), (&alternate, &valid)] {
            let rows = [
                leg(true, SPLIT, CREDIT),
                leg(false, END, DEBIT),
                first.clone(),
            ];
            let result =
                collect_with_alternate_tail(&rows, &headers, Some(second.clone())).unwrap();
            assert!(!result.coverage.is_complete());
            assert_eq!(result.coverage.logical_non_row_carriers, 0);
        }
    }
}
