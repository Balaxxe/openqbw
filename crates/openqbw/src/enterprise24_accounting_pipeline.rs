//! Evidence-bound Enterprise 24 accounting extraction orchestration.
//!
//! This module is deliberately a *pipeline*, rather than another row parser.
//! It connects the one-pass page inventory, versioned partial-prefix policies,
//! candidate consensus, Account identity resolution, and the normalized ledger
//! hand-off contract.  A successful partial decode is not a claim that the
//! complete physical row is understood.  Consequently, a missing family,
//! unresolved page candidate, or an explicitly unsupported family prevents
//! construction of [`crate::DecodedAccounts`], [`crate::DecodedPostings`], and
//! [`crate::Ledger`].

use std::collections::{BTreeMap, BTreeSet};

use opensqlany::{
    BooleanTailLayout, ColumnType, EnumLayout, NullBitmapCoverage, NullBitmapLayout, NumericLayout,
    PartialDecodedRow, RowPrefixLayout, RowSchema, Value, VariableLengthLayout,
    VariableOverflowLayout, decode_row_prefix_and_boolean_tail,
};
use thiserror::Error;

use crate::{
    AccountId, AccountRowStateEvidence, CheckVoidCompanionMasterEvidence, CompleteCoverage,
    CurrentState, DebitCredit, DebitCreditAmount, DecodedAccounts, DecodedPostings,
    DecoderIdentity, Enterprise24AccountingTable, EnterprisePostingAdaptation,
    EnterprisePostingExclusion, EnterpriseTableScan, GeneralJournalHeaderMetadataWitness, Ledger,
    LedgerAdapter, MaterializedAccountRow, MaterializedBillHeaderRow, MaterializedBillPostingRow,
    MaterializedCheckPostingRow, MaterializedCheckVoidCompanionCarrier,
    MaterializedGeneralJournalDisposition, Posting, PostingDisposition, PostingExclusion,
    PostingExclusionReason, PostingId, PostingProvenance, RowStorageAttestation, SourceSnapshotId,
    SysColumn, SysTableEntry, TransactionId, adapt_enterprise_posting_row_partial,
    adapt_materialized_bill_posting_row, adapt_materialized_check_posting_row,
    adapt_materialized_general_journal_posting_row, boolean_value_by_column_name,
    classify_materialized_check_void_companion,
    classify_materialized_general_journal_rows_with_header_witnesses,
    decode_schema_account_row_partial, prefix_value_by_column_name,
    resolve_enterprise24_account_type18, validate_enterprise24_r21_schema_manifest,
};

/// Compatibility state of a table-bound partial decoder policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Enterprise24PartialPolicyStatus {
    /// The named prefix and Boolean sidecar may be decoded, but all later
    /// non-Boolean bytes remain opaque.
    Partial,
    /// The prefix boundary is known, but the exact storage layout is pending.
    LayoutPending,
    /// No production partial layout is available for this table.
    Unsupported,
}

/// One versioned, table-bound prefix policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Enterprise24PartialTablePolicy {
    /// Physical Enterprise table.
    pub table: Enterprise24AccountingTable,
    /// Stable policy/version label used in diagnostics and provenance.
    pub version: &'static str,
    /// Highest one-based catalog ordinal decoded by this policy.
    ///
    /// It is a prefix boundary, not a complete-row assertion.
    pub through_ordinal: Option<u32>,
    /// Whether this policy has a decoder at all.
    pub status: Enterprise24PartialPolicyStatus,
    /// Sole accepted row-storage layout when all of its parameters are proven.
    pub storage: Option<RowStorageAttestation>,
}

const PREFIX_TWO_DECLARED_4096_POINTER_16: RowStorageAttestation = RowStorageAttestation {
    uncompressed: true,
    boolean_tail: BooleanTailLayout::InlineBytes,
    numeric_layout: NumericLayout::EnterpriseMaterializedRaw,
    enum_layout: EnumLayout::Unsupported,
    variable_overflow_layout: VariableOverflowLayout::Pointer { width: 16 },
    variable_length_layout: VariableLengthLayout::DeclaredWidth {
        wide_at_or_above: 4096,
    },
    null_bitmap_layout: NullBitmapLayout::MsbPresent,
    null_bitmap_coverage: NullBitmapCoverage::NullableColumns,
    row_prefix_layout: RowPrefixLayout::TwoByteCarrier,
};

const PREFIX_TWO_U8: RowStorageAttestation = RowStorageAttestation {
    uncompressed: true,
    boolean_tail: BooleanTailLayout::InlineBytes,
    numeric_layout: NumericLayout::EnterpriseMaterializedRaw,
    enum_layout: EnumLayout::Unsupported,
    variable_overflow_layout: VariableOverflowLayout::Unsupported,
    variable_length_layout: VariableLengthLayout::U8,
    null_bitmap_layout: NullBitmapLayout::MsbPresent,
    null_bitmap_coverage: NullBitmapCoverage::NullableColumns,
    row_prefix_layout: RowPrefixLayout::TwoByteCarrier,
};

const PREFIX_ONE_U8: RowStorageAttestation = RowStorageAttestation {
    uncompressed: true,
    boolean_tail: BooleanTailLayout::InlineBytes,
    numeric_layout: NumericLayout::EnterpriseMaterializedRaw,
    enum_layout: EnumLayout::Unsupported,
    variable_overflow_layout: VariableOverflowLayout::Unsupported,
    variable_length_layout: VariableLengthLayout::U8,
    null_bitmap_layout: NullBitmapLayout::MsbPresent,
    null_bitmap_coverage: NullBitmapCoverage::NullableColumns,
    row_prefix_layout: RowPrefixLayout::OneByteCarrier,
};

/// Table-3047 e4 Check rows: bounded through `amount_amt` (ordinal 33),
/// with schema-derived variable-field framing and an inline Boolean sidecar.
const CHECK_PREFIX_ONE_DECLARED_4096_POINTER_16: RowStorageAttestation = RowStorageAttestation {
    uncompressed: true,
    boolean_tail: BooleanTailLayout::InlineBytes,
    numeric_layout: NumericLayout::EnterpriseMaterializedRaw,
    enum_layout: EnumLayout::Unsupported,
    variable_overflow_layout: VariableOverflowLayout::Pointer { width: 16 },
    variable_length_layout: VariableLengthLayout::DeclaredWidth {
        wide_at_or_above: 4096,
    },
    null_bitmap_layout: NullBitmapLayout::MsbPresent,
    null_bitmap_coverage: NullBitmapCoverage::NullableColumns,
    row_prefix_layout: RowPrefixLayout::OneByteCarrier,
};

/// Current R21 partial-prefix policies.
///
/// The boundaries are the evidence-backed probe boundaries. Dedicated physical
/// grammars are collected separately from schema-prefix layouts.
pub const ENTERPRISE24_R21_PARTIAL_TABLE_POLICIES: [Enterprise24PartialTablePolicy; 6] = [
    Enterprise24PartialTablePolicy {
        table: Enterprise24AccountingTable::AccountUser,
        version: "enterprise24-r21-account-prefix-v1",
        through_ordinal: Some(24),
        status: Enterprise24PartialPolicyStatus::Partial,
        storage: Some(PREFIX_TWO_DECLARED_4096_POINTER_16),
    },
    Enterprise24PartialTablePolicy {
        table: Enterprise24AccountingTable::BillPaymentCheckLine,
        version: "enterprise24-r21-bill-payment-check-prefix-v1",
        through_ordinal: Some(33),
        status: Enterprise24PartialPolicyStatus::Partial,
        storage: Some(PREFIX_TWO_DECLARED_4096_POINTER_16),
    },
    Enterprise24PartialTablePolicy {
        table: Enterprise24AccountingTable::BillLine,
        version: "enterprise24-r21-bill-lifecycle-prefix-v3",
        through_ordinal: Some(34),
        status: Enterprise24PartialPolicyStatus::Partial,
        storage: Some(PREFIX_TWO_U8),
    },
    Enterprise24PartialTablePolicy {
        table: Enterprise24AccountingTable::CheckLine,
        // E4 accounting rows are schema-decoded only through amount ordinal
        // 33. The fixed kind-64 void companions remain carrier-only rows.
        version: "enterprise24-r21-check-e4-prefix-v2",
        through_ordinal: Some(33),
        status: Enterprise24PartialPolicyStatus::Partial,
        storage: Some(CHECK_PREFIX_ONE_DECLARED_4096_POINTER_16),
    },
    Enterprise24PartialTablePolicy {
        table: Enterprise24AccountingTable::DepositLine,
        version: "enterprise24-r21-deposit-prefix-v2",
        through_ordinal: Some(28),
        status: Enterprise24PartialPolicyStatus::Partial,
        storage: Some(PREFIX_ONE_U8),
    },
    Enterprise24PartialTablePolicy {
        table: Enterprise24AccountingTable::GeneralJournalLine,
        version: "enterprise24-r21-general-journal-materialized-v1",
        through_ordinal: None,
        status: Enterprise24PartialPolicyStatus::Partial,
        storage: None,
    },
];

/// Looks up the policy for an accounting line or Account table.
#[must_use]
pub fn enterprise24_r21_partial_table_policy(
    table: Enterprise24AccountingTable,
) -> Option<Enterprise24PartialTablePolicy> {
    ENTERPRISE24_R21_PARTIAL_TABLE_POLICIES
        .iter()
        .copied()
        .find(|policy| policy.table == table)
}

fn policy_schema_matches(policy: Enterprise24PartialTablePolicy, schema: &RowSchema) -> bool {
    let Some(storage) = policy.storage else {
        return false;
    };
    storage.uncompressed
        && schema.boolean_tail == storage.boolean_tail
        && schema.numeric_layout == storage.numeric_layout
        && schema.enum_layout == storage.enum_layout
        && schema.variable_overflow_layout == storage.variable_overflow_layout
        && schema.variable_length_layout == storage.variable_length_layout
        && schema.null_bitmap_layout == storage.null_bitmap_layout
        && schema.null_bitmap_coverage == storage.null_bitmap_coverage
        && schema.row_prefix_layout == storage.row_prefix_layout
}

/// One candidate record after a versioned partial decode.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Enterprise24PartialRecordCandidate {
    /// Exact materialized record bytes retained only while local extraction runs.
    pub bytes: Vec<u8>,
    /// Prefix and Boolean-tail values established by the table policy.
    pub partial: PartialDecodedRow,
}

/// One consensus-resolved logical physical row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Enterprise24PartialRecord {
    /// Raw QBW page number.
    pub raw_page_number: u64,
    /// Materialized page directory record identifier.
    pub record_id: u16,
    /// One candidate's raw row bytes. Equal prefix semantics, not equal opaque
    /// bytes, is the candidate-resolution condition.
    pub bytes: Vec<u8>,
    /// Consensus prefix/Boolean-tail values.
    pub partial: PartialDecodedRow,
}

/// Resolves a row's materialization candidates only when their decoded prefix
/// semantics agree exactly.
///
/// Opaque bytes may differ because this pipeline deliberately does not claim
/// to decode later columns. The returned candidate is therefore only a carrier
/// for the first bounded byte sequence and the consensus partial value; it is
/// never a justification for choosing one opaque-tail interpretation.
#[must_use]
pub fn resolve_enterprise24_partial_record_candidates(
    candidates: &[Enterprise24PartialRecordCandidate],
) -> Option<Enterprise24PartialRecordCandidate> {
    let first = candidates.first()?;
    candidates
        .iter()
        .skip(1)
        .all(|candidate| candidate.partial == first.partial)
        .then(|| first.clone())
}

/// Complete candidate-resolution accounting for one partial table scan.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Enterprise24PartialTableCoverage {
    /// Physical table being covered.
    pub table_id: u32,
    /// Candidate page groups considered.
    pub candidate_page_groups: u64,
    /// Independent persisted SYSTABLE logical row count.
    pub expected_logical_records: Option<u64>,
    /// Independent persisted SYSTABLE table page count.
    pub expected_table_pages: Option<u32>,
    /// Independently persisted count of external table pages.  Enterprise
    /// table-page groups cover both the primary and external page lists.
    pub expected_external_table_pages: Option<u32>,
    /// Resolved physical logical rows.
    pub resolved_records: u64,
    /// Candidate groups/records that could not produce one consensus result.
    pub unresolved_records: u64,
    /// Missing materialized directory entries observed in any candidate.
    pub missing_records: u64,
    /// Directory record identifiers whose availability differed between
    /// materialization candidates. This includes record IDs outside one
    /// candidate's declared directory domain. Such a page has no consensus
    /// carrier for those IDs and cannot yield complete extraction coverage.
    pub candidate_directory_disagreements: u64,
    /// Rows rejected by the partial decoder.
    pub decode_failures: u64,
    /// Bounded directory carriers proven not to be rows in this table's
    /// logical row domain. They remain counted rather than being discarded.
    pub non_row_artifacts: u64,
    /// Schema-decoded kind-64 Bill carriers proven to be non-posting logical
    /// rows by the table-3040 header witness and a complete retained family.
    pub logical_non_row_carriers: u64,
    /// Empty continuation segments whose same-table destination is retained.
    pub forwarding_alias_records: u64,
    /// Isolated text-payload pages corroborated by external-page coverage.
    pub external_text_payload_pages: u64,
    /// A bounded surplus of candidate pages with no declared directory rows.
    /// Observed and catalogued page counts remain separately available.
    pub certified_empty_surplus_page_groups: u64,
    /// Explicitly unsupported policy, if applicable.
    pub unsupported: bool,
    /// The prefix is known but storage facts required for decoding are absent.
    pub layout_pending: bool,
}

impl Enterprise24PartialTableCoverage {
    /// Whether this table's physical and logical coverage attestation is
    /// complete for its policy.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.complete()
    }

    fn complete(&self) -> bool {
        !self.unsupported
            && !self.layout_pending
            && self.unresolved_records == 0
            && self.decode_failures == 0
            && self.candidate_directory_disagreements == 0
            && self.expected_logical_records.is_some_and(|expected| {
                self.resolved_records
                    .checked_add(self.logical_non_row_carriers)
                    == Some(expected)
            })
            && (self.logical_non_row_carriers == 0
                || self.table_id == Enterprise24AccountingTable::BillLine.id())
            && (self.certified_empty_surplus_page_groups == 0
                || ((self.table_id == Enterprise24AccountingTable::GeneralJournalLine.id()
                    || self.table_id == Enterprise24AccountingTable::CheckLine.id())
                    && self.certified_empty_surplus_page_groups == 1
                    && self.resolved_records > 0))
            && self.expected_table_pages.is_none_or(|primary| {
                u64::from(primary)
                    .checked_add(u64::from(self.expected_external_table_pages.unwrap_or(0)))
                    .and_then(|expected| {
                        expected.checked_add(self.certified_empty_surplus_page_groups)
                    })
                    .is_some_and(|expected| expected == self.candidate_page_groups)
            })
    }
}

/// Independent logical table coverage read from SYSTABLE.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Enterprise24TableCoverageExpectation {
    /// Persisted logical application row count.
    pub logical_records: u64,
    /// Persisted count of table pages.
    pub table_pages: u32,
    /// Persisted external-table page count.
    pub external_table_pages: u32,
}

impl From<&SysTableEntry> for Enterprise24TableCoverageExpectation {
    fn from(table: &SysTableEntry) -> Self {
        Self {
            logical_records: table.row_count,
            table_pages: table.table_page_count,
            external_table_pages: table.ext_page_count,
        }
    }
}

/// A partial table collection with no implicit candidate selection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Enterprise24PartialTableRows {
    /// Table policy used to decode rows.
    pub policy: Enterprise24PartialTablePolicy,
    /// Consensus-resolved rows.
    pub records: Vec<Enterprise24PartialRecord>,
    /// Coverage and unresolved-candidate diagnostics.
    pub coverage: Enterprise24PartialTableCoverage,
}

/// Candidate-directory consensus for one materialized page group.
///
/// The common record IDs are the intersection of every candidate directory's
/// in-range, present entries. Empty slots agreed by every candidate are
/// preserved separately, while any non-uniform availability or record-count
/// domain is retained as a fail-closed disagreement. In particular, callers
/// must never iterate the maximum candidate record count and treat its tail
/// as source rows.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct CandidateDirectoryConsensus {
    common_record_ids: Vec<u16>,
    agreed_empty_record_ids: Vec<u16>,
    disagreement_record_count: u64,
}

fn candidate_directory_consensus<F>(
    record_counts: &[u16],
    mut present: F,
) -> CandidateDirectoryConsensus
where
    F: FnMut(usize, u16) -> bool,
{
    let Some(&minimum_count) = record_counts.iter().min() else {
        return CandidateDirectoryConsensus::default();
    };
    let maximum_count = record_counts.iter().copied().max().unwrap_or(minimum_count);
    let mut result = CandidateDirectoryConsensus {
        disagreement_record_count: u64::from(maximum_count - minimum_count),
        ..CandidateDirectoryConsensus::default()
    };
    for record_id in 0..minimum_count {
        let present_count = record_counts
            .iter()
            .enumerate()
            .filter(|(candidate_index, _)| present(*candidate_index, record_id))
            .count();
        if present_count == record_counts.len() {
            result.common_record_ids.push(record_id);
        } else if present_count == 0 {
            result.agreed_empty_record_ids.push(record_id);
        } else {
            result.disagreement_record_count += 1;
        }
    }
    result
}

/// Extracts partial rows from an already one-pass-scanned table.
///
/// Every materialization candidate for a `(page, record_id)` must decode to
/// identical partial semantics. Candidate byte differences in the opaque tail
/// do not select a winner. Missing slots and decoding failures are retained in
/// coverage. Empty directory slots are expected non-records; the independent
/// SYSTABLE logical-record and table-page expectations determine completeness.
pub fn collect_enterprise24_partial_table_rows(
    scan: &EnterpriseTableScan,
    policy: Enterprise24PartialTablePolicy,
    schema: &RowSchema,
    expectation: Enterprise24TableCoverageExpectation,
) -> Result<Enterprise24PartialTableRows, Enterprise24AccountingPipelineError> {
    // Bill's complete bounded carrier grammar is stricter than its current
    // prefix policy.  Route it before inspecting a generic schema so a
    // non-row directory artifact cannot be misreported as a schema failure.
    if policy.table == Enterprise24AccountingTable::BillLine {
        return collect_enterprise24_bill_table_rows(scan, expectation);
    }
    if scan.target_table_id != policy.table.id() {
        return Err(Enterprise24AccountingPipelineError::ScanTableMismatch {
            scan_table_id: scan.target_table_id,
            policy_table_id: policy.table.id(),
        });
    }
    let mut coverage = Enterprise24PartialTableCoverage {
        table_id: policy.table.id(),
        candidate_page_groups: scan.candidate_groups.len() as u64,
        expected_logical_records: Some(expectation.logical_records),
        expected_table_pages: Some(expectation.table_pages),
        expected_external_table_pages: Some(expectation.external_table_pages),
        unsupported: policy.status == Enterprise24PartialPolicyStatus::Unsupported,
        layout_pending: policy.status == Enterprise24PartialPolicyStatus::LayoutPending,
        ..Enterprise24PartialTableCoverage::default()
    };
    if policy.status != Enterprise24PartialPolicyStatus::Partial {
        return Ok(Enterprise24PartialTableRows {
            policy,
            records: Vec::new(),
            coverage,
        });
    }
    let Some(through) = policy.through_ordinal else {
        return Err(
            Enterprise24AccountingPipelineError::PolicyRequiresDedicatedCollector {
                table_id: policy.table.id(),
            },
        );
    };
    if !policy_schema_matches(policy, schema) {
        return Err(Enterprise24AccountingPipelineError::PolicyStorageMismatch {
            table_id: policy.table.id(),
        });
    }
    let mut records = Vec::new();
    for group in &scan.candidate_groups {
        let record_counts: Vec<_> = group
            .candidates
            .iter()
            .map(|candidate| candidate.table_page().record_count())
            .collect();
        let directory =
            candidate_directory_consensus(&record_counts, |candidate_index, record_id| {
                group.candidates[candidate_index]
                    .table_page()
                    .record(record_id)
                    .is_ok()
            });
        coverage.missing_records += directory.agreed_empty_record_ids.len() as u64;
        coverage.candidate_directory_disagreements += directory.disagreement_record_count;
        for record_id in directory.common_record_ids {
            let mut decoded = Vec::new();
            let mut any_failure = false;
            for page in &group.candidates {
                let record = page
                    .table_page()
                    .record(record_id)
                    .expect("candidate-directory consensus established presence");
                let bytes = record.bytes().to_vec();
                match decode_row_prefix_and_boolean_tail(&bytes, schema, through) {
                    Ok(partial) => {
                        decoded.push(Enterprise24PartialRecordCandidate { bytes, partial })
                    }
                    Err(_) => any_failure = true,
                }
            }
            if any_failure {
                coverage.decode_failures += 1;
            }
            if any_failure || decoded.len() != group.candidates.len() {
                coverage.unresolved_records += 1;
                continue;
            }
            let Some(first) = resolve_enterprise24_partial_record_candidates(&decoded) else {
                coverage.unresolved_records += 1;
                continue;
            };
            coverage.resolved_records += 1;
            records.push(Enterprise24PartialRecord {
                raw_page_number: group.raw_page_number,
                record_id,
                bytes: first.bytes,
                partial: first.partial,
            });
        }
    }
    Ok(Enterprise24PartialTableRows {
        policy,
        records,
        coverage,
    })
}

/// Collects table-3042 Bill carriers with the complete bounded Bill grammar.
///
/// Forwarding aliases are resolved against retained same-table rows. An
/// isolated external text segment requires a complete catalogued page and
/// logical-row partition. Candidates must agree on Bill semantics or the
/// exact continuation locator; no unknown record is dropped to fit a count.
pub fn collect_enterprise24_bill_table_rows(
    scan: &EnterpriseTableScan,
    expectation: Enterprise24TableCoverageExpectation,
) -> Result<Enterprise24PartialTableRows, Enterprise24AccountingPipelineError> {
    collect_bill_table_rows(scan, expectation, None)
}

/// Collect Bill monetary rows with consensus schema-bound lifecycle flags.
/// Forwarding and external text retain their separate coverage proofs.
pub fn collect_enterprise24_bill_table_rows_with_lifecycle_schema(
    scan: &EnterpriseTableScan,
    schema: &RowSchema,
    expectation: Enterprise24TableCoverageExpectation,
) -> Result<Enterprise24PartialTableRows, Enterprise24AccountingPipelineError> {
    collect_bill_table_rows(scan, expectation, Some(schema))
}

fn collect_bill_table_rows(
    scan: &EnterpriseTableScan,
    expectation: Enterprise24TableCoverageExpectation,
    schema: Option<&RowSchema>,
) -> Result<Enterprise24PartialTableRows, Enterprise24AccountingPipelineError> {
    let policy = enterprise24_r21_partial_table_policy(Enterprise24AccountingTable::BillLine)
        .expect("Bill policy is static");
    if scan.target_table_id != policy.table.id() {
        return Err(Enterprise24AccountingPipelineError::ScanTableMismatch {
            scan_table_id: scan.target_table_id,
            policy_table_id: policy.table.id(),
        });
    }
    if schema.is_some_and(|schema| !policy_schema_matches(policy, schema)) {
        return Err(Enterprise24AccountingPipelineError::PolicyStorageMismatch {
            table_id: policy.table.id(),
        });
    }
    let mut coverage = Enterprise24PartialTableCoverage {
        table_id: policy.table.id(),
        candidate_page_groups: scan.candidate_groups.len() as u64,
        expected_logical_records: Some(expectation.logical_records),
        expected_table_pages: Some(expectation.table_pages),
        expected_external_table_pages: Some(expectation.external_table_pages),
        ..Enterprise24PartialTableCoverage::default()
    };
    let mut records = Vec::new();
    let mut aliases = Vec::new();
    let mut external_text_candidates = 0_u64;
    for group in &scan.candidate_groups {
        let counts = group
            .candidates
            .iter()
            .map(|page| page.table_page().record_count())
            .collect::<Vec<_>>();
        let directory = candidate_directory_consensus(&counts, |candidate, record| {
            group.candidates[candidate]
                .table_page()
                .record(record)
                .is_ok()
        });
        coverage.missing_records += directory.agreed_empty_record_ids.len() as u64;
        coverage.candidate_directory_disagreements += directory.disagreement_record_count;
        let isolated_single_record_group =
            group.candidates.len() == 1 && counts == [1] && directory.common_record_ids.len() == 1;
        for record_id in directory.common_record_ids {
            let candidates = group
                .candidates
                .iter()
                .map(|page| {
                    page.table_page()
                        .record(record_id)
                        .expect("candidate-directory consensus established presence")
                        .bytes()
                        .to_vec()
                })
                .collect::<Vec<_>>();
            let parsed = candidates
                .iter()
                .map(|bytes| MaterializedBillPostingRow::parse(bytes))
                .collect::<Vec<_>>();
            if parsed.iter().all(Result::is_ok) {
                let first = parsed[0].as_ref().expect("all candidates parsed");
                if !parsed
                    .iter()
                    .skip(1)
                    .all(|candidate| candidate.as_ref() == Ok(first))
                {
                    coverage.unresolved_records += 1;
                    continue;
                }
                let partial = if let Some(schema) = schema {
                    let decoded = candidates
                        .iter()
                        .map(|bytes| {
                            decode_row_prefix_and_boolean_tail(
                                bytes,
                                schema,
                                policy.through_ordinal.expect("Bill prefix"),
                            )
                            .map(|partial| {
                                Enterprise24PartialRecordCandidate {
                                    bytes: bytes.clone(),
                                    partial,
                                }
                            })
                        })
                        .collect::<Result<Vec<_>, _>>();
                    let resolved = decoded.ok().and_then(|decoded| {
                        resolve_enterprise24_partial_record_candidates(&decoded)
                    });
                    let Some(resolved) = resolved else {
                        coverage.decode_failures += 1;
                        coverage.unresolved_records += 1;
                        continue;
                    };
                    resolved.partial
                } else {
                    empty_physical_partial(&candidates[0])
                };
                let bytes = candidates[0].clone();
                coverage.resolved_records += 1;
                records.push(Enterprise24PartialRecord {
                    raw_page_number: group.raw_page_number,
                    record_id,
                    partial,
                    bytes,
                });
            } else if let Some(destination) = consensus_forwarding_locator(&candidates) {
                aliases.push(((group.raw_page_number, record_id), destination));
            } else if isolated_single_record_group
                && is_r21_bill_external_text_payload(&candidates[0])
            {
                external_text_candidates += 1;
            } else {
                coverage.decode_failures += 1;
                coverage.unresolved_records += 1;
            }
        }
    }
    if validate_forwarding_aliases(&records, &aliases, |bytes| {
        MaterializedBillPostingRow::parse(bytes).is_ok()
    }) {
        coverage.forwarding_alias_records = aliases.len() as u64;
        coverage.non_row_artifacts += aliases.len() as u64;
    } else {
        coverage.decode_failures += aliases.len() as u64;
        coverage.unresolved_records += aliases.len() as u64;
    }
    if external_text_candidates != 0 {
        let expected_pages =
            u64::from(expectation.table_pages) + u64::from(expectation.external_table_pages);
        if external_text_candidates == 1
            && expectation.external_table_pages == 1
            && coverage.candidate_page_groups == expected_pages
            && coverage.resolved_records == expectation.logical_records
            && coverage.unresolved_records == 0
            && coverage.decode_failures == 0
            && coverage.candidate_directory_disagreements == 0
        {
            coverage.external_text_payload_pages = 1;
        } else {
            coverage.decode_failures += external_text_candidates;
            coverage.unresolved_records += external_text_candidates;
        }
    }
    Ok(Enterprise24PartialTableRows {
        policy,
        records,
        coverage,
    })
}

/// Collects Bill lines with the complete Bill schema and consensus-resolved
/// table-3040 master witnesses. This additionally recognizes the narrow
/// non-posting kind-64 split/link carrier chain and terminal carriers for a
/// proven canonical-zero source/split pair. Carriers never become postings.
pub fn collect_enterprise24_bill_table_rows_with_context(
    scan: &EnterpriseTableScan,
    schema: &RowSchema,
    bill_header_masters: &BTreeSet<u32>,
    expectation: Enterprise24TableCoverageExpectation,
) -> Result<Enterprise24PartialTableRows, Enterprise24AccountingPipelineError> {
    collect_bill_rows_with_header_evidence(scan, schema, bill_header_masters, None, expectation)
}

fn collect_bill_rows_with_header_evidence(
    scan: &EnterpriseTableScan,
    schema: &RowSchema,
    bill_header_masters: &BTreeSet<u32>,
    bill_headers: Option<&crate::bill_documents::BillHeaderIndex>,
    expectation: Enterprise24TableCoverageExpectation,
) -> Result<Enterprise24PartialTableRows, Enterprise24AccountingPipelineError> {
    let policy = enterprise24_r21_partial_table_policy(Enterprise24AccountingTable::BillLine)
        .expect("Bill policy is static");
    if scan.target_table_id != policy.table.id() {
        return Err(Enterprise24AccountingPipelineError::ScanTableMismatch {
            scan_table_id: scan.target_table_id,
            policy_table_id: policy.table.id(),
        });
    }
    if !policy_schema_matches(policy, schema) {
        return Err(Enterprise24AccountingPipelineError::PolicyStorageMismatch {
            table_id: policy.table.id(),
        });
    }
    let through = policy
        .through_ordinal
        .expect("Bill policy has a bounded prefix");
    let mut coverage = Enterprise24PartialTableCoverage {
        table_id: policy.table.id(),
        candidate_page_groups: scan.candidate_groups.len() as u64,
        expected_logical_records: Some(expectation.logical_records),
        expected_table_pages: Some(expectation.table_pages),
        expected_external_table_pages: Some(expectation.external_table_pages),
        ..Enterprise24PartialTableCoverage::default()
    };
    let mut records = Vec::new();
    let mut pending_carriers = Vec::new();
    let mut memo_sources = BTreeMap::new();
    for group in &scan.candidate_groups {
        let counts = group
            .candidates
            .iter()
            .map(|page| page.table_page().record_count())
            .collect::<Vec<_>>();
        let directory = candidate_directory_consensus(&counts, |candidate, record| {
            group.candidates[candidate]
                .table_page()
                .record(record)
                .is_ok()
        });
        coverage.missing_records += directory.agreed_empty_record_ids.len() as u64;
        coverage.candidate_directory_disagreements += directory.disagreement_record_count;
        for record_id in directory.common_record_ids {
            let decoded = group
                .candidates
                .iter()
                .map(|page| {
                    let bytes = page
                        .table_page()
                        .record(record_id)
                        .expect("consensus presence")
                        .bytes()
                        .to_vec();
                    decode_row_prefix_and_boolean_tail(&bytes, schema, through)
                        .map(|partial| Enterprise24PartialRecordCandidate { bytes, partial })
                })
                .collect::<Vec<_>>();
            if decoded.iter().any(Result::is_err) {
                coverage.decode_failures += 1;
                coverage.unresolved_records += 1;
                continue;
            }
            let decoded = decoded.into_iter().map(Result::unwrap).collect::<Vec<_>>();
            let Some(first) = resolve_enterprise24_partial_record_candidates(&decoded) else {
                coverage.unresolved_records += 1;
                continue;
            };
            let parsed = decoded
                .iter()
                .map(|candidate| MaterializedBillPostingRow::parse(&candidate.bytes))
                .collect::<Vec<_>>();
            if parsed.iter().all(Result::is_ok) {
                let first_posting = parsed[0].as_ref().expect("all postings parsed");
                if !parsed
                    .iter()
                    .skip(1)
                    .all(|posting| posting.as_ref() == Ok(first_posting))
                {
                    coverage.unresolved_records += 1;
                    continue;
                }
                coverage.resolved_records += 1;
                records.push(Enterprise24PartialRecord {
                    raw_page_number: group.raw_page_number,
                    record_id,
                    bytes: first.bytes,
                    partial: first.partial,
                });
            } else if parsed.iter().all(Result::is_err)
                && decoded
                    .iter()
                    .all(|candidate| is_bill_kind64_framing(&candidate.bytes))
            {
                // Prefix consensus alone cannot establish that the remaining fields
                // contain only a memo. Check the entire slot before using this rule.
                if let Some(headers) = bill_headers
                    && decoded
                        .iter()
                        .all(|candidate| candidate.bytes == first.bytes)
                    && let Some((target, source)) = terminal_memo_source(&first, schema, headers)
                {
                    memo_sources.insert(target, source);
                }
                pending_carriers.push(first);
            } else {
                coverage.decode_failures += 1;
                coverage.unresolved_records += 1;
            }
        }
    }
    let accepted_carriers = attested_bill_carrier_targets(
        &pending_carriers,
        &records,
        schema,
        bill_header_masters,
        &memo_sources,
    );
    let mut pending_targets = BTreeSet::new();
    for carrier in &pending_carriers {
        let unique_target = named_u32(schema, &carrier.partial, "target_id")
            .is_some_and(|target| pending_targets.insert(target));
        if unique_target
            && named_u32(schema, &carrier.partial, "target_id")
                .is_some_and(|target| accepted_carriers.contains(&target))
        {
            coverage.non_row_artifacts += 1;
            coverage.logical_non_row_carriers += 1;
        } else {
            coverage.decode_failures += 1;
            coverage.unresolved_records += 1;
        }
    }
    Ok(Enterprise24PartialTableRows {
        policy,
        records,
        coverage,
    })
}

/// Resolves distinct table-3040 Bill-header master witnesses only when every
/// materialization candidate for the same physical slot agrees.
pub fn collect_enterprise24_bill_header_master_witnesses(
    scan: &EnterpriseTableScan,
) -> Result<BTreeSet<u32>, Enterprise24AccountingPipelineError> {
    if scan.target_table_id != Enterprise24AccountingTable::BillHeader.id() {
        return Err(Enterprise24AccountingPipelineError::ScanTableMismatch {
            scan_table_id: scan.target_table_id,
            policy_table_id: Enterprise24AccountingTable::BillHeader.id(),
        });
    }
    let mut witnesses = BTreeSet::new();
    for group in &scan.candidate_groups {
        let counts = group
            .candidates
            .iter()
            .map(|page| page.table_page().record_count())
            .collect::<Vec<_>>();
        let directory = candidate_directory_consensus(&counts, |candidate, record| {
            group.candidates[candidate]
                .table_page()
                .record(record)
                .is_ok()
        });
        if directory.disagreement_record_count != 0 {
            return Err(Enterprise24AccountingPipelineError::BillHeaderWitnessResolutionFailed);
        }
        for record_id in directory.common_record_ids {
            let headers = group
                .candidates
                .iter()
                .map(|page| {
                    MaterializedBillHeaderRow::parse(
                        page.table_page()
                            .record(record_id)
                            .expect("consensus presence")
                            .bytes(),
                    )
                })
                .collect::<Vec<_>>();
            if !headers.iter().all(Result::is_ok) {
                return Err(Enterprise24AccountingPipelineError::BillHeaderWitnessResolutionFailed);
            }
            let first = headers[0].as_ref().expect("all headers parsed");
            if !headers
                .iter()
                .skip(1)
                .all(|header| header.as_ref() == Ok(first))
                || !witnesses.insert(first.bill_master_record_number())
            {
                return Err(Enterprise24AccountingPipelineError::BillHeaderWitnessResolutionFailed);
            }
        }
    }
    Ok(witnesses)
}

fn is_bill_kind64_framing(bytes: &[u8]) -> bool {
    bytes.len() >= 5
        && usize::from(u16::from_le_bytes([bytes[0], bytes[1]])) == bytes.len()
        && bytes[2] == 0x40
        && bytes[3] == 0x02
        && bytes[4] == 0x64
}

fn named_u32(schema: &RowSchema, partial: &PartialDecodedRow, name: &str) -> Option<u32> {
    match prefix_value_by_column_name(schema, partial, name).ok()?? {
        Value::Integer(value) => u32::try_from(*value).ok().filter(|value| *value != 0),
        _ => None,
    }
}

fn named_null(schema: &RowSchema, partial: &PartialDecodedRow, name: &str) -> bool {
    matches!(
        prefix_value_by_column_name(schema, partial, name),
        Ok(Some(Value::Null))
    )
}

fn named_bool(schema: &RowSchema, partial: &PartialDecodedRow, name: &str) -> Option<bool> {
    match boolean_value_by_column_name(schema, partial, name).ok()?? {
        Value::Boolean(value) => Some(*value),
        _ => None,
    }
}

fn bill_nonposting_carrier_identity(
    carrier: &Enterprise24PartialRecordCandidate,
    schema: &RowSchema,
) -> Option<(u32, u32, u32, u32)> {
    if !is_bill_kind64_framing(&carrier.bytes)
        || !named_null(schema, &carrier.partial, "account_id")
        || !named_null(schema, &carrier.partial, "amount_amt")
        || named_bool(schema, &carrier.partial, "is_source_bool") != Some(false)
        || named_bool(schema, &carrier.partial, "is_no_post_bool") != Some(false)
        || named_bool(schema, &carrier.partial, "is_memorized_transaction_bool") != Some(false)
        || named_bool(schema, &carrier.partial, "is_split_bool") != Some(true)
        || named_bool(schema, &carrier.partial, "is_arap_bool") != Some(true)
    {
        return None;
    }
    Some((
        named_u32(schema, &carrier.partial, "target_id")?,
        named_u32(schema, &carrier.partial, "transaction_id")?,
        named_u32(schema, &carrier.partial, "next_target_id")?,
        named_u32(schema, &carrier.partial, "sibling_account_id")?,
    ))
}

fn bill_carrier_context(schema: &RowSchema, row: &PartialDecodedRow) -> Option<(Value, Value)> {
    Some((
        prefix_value_by_column_name(schema, row, "transaction_date")
            .ok()??
            .clone(),
        prefix_value_by_column_name(schema, row, "transaction_view_type")
            .ok()??
            .clone(),
    ))
}

struct BillCarrierFamily {
    context: (Value, Value),
    accounts: BTreeSet<u32>,
    targets: BTreeSet<u32>,
}

fn attested_bill_carrier_family(
    family: &[&Enterprise24PartialRecord],
    schema: &RowSchema,
) -> Option<BillCarrierFamily> {
    if family.len() < 2 {
        return None;
    }
    let context = bill_carrier_context(schema, &family[0].partial)?;
    let mut accounts = BTreeSet::new();
    let mut targets = BTreeSet::new();
    let mut balance = 0_i128;
    for record in family {
        let posting = MaterializedBillPostingRow::parse(&record.bytes).ok()?;
        if posting.has_canonical_zero_amount()
            || !targets.insert(posting.target_record_number())
            || bill_carrier_context(schema, &record.partial)? != context
        {
            return None;
        }
        accounts.insert(posting.account_record_number());
        balance += i128::from(posting.signed_cents());
    }
    (accounts.len() >= 2 && balance == 0).then_some(BillCarrierFamily {
        context,
        accounts,
        targets,
    })
}

struct BillCarrierNode {
    master: u32,
    next: u32,
    sibling: u32,
    context: (Value, Value),
}

/// Return the terminal's target and its unique posted Bill header's source target.
/// A header master alone does not establish the start of the posting chain.
fn terminal_memo_source(
    carrier: &Enterprise24PartialRecordCandidate,
    schema: &RowSchema,
    headers: &crate::bill_documents::BillHeaderIndex,
) -> Option<(u32, u32)> {
    // The supported shape is one source, one monetary split, then the memo.
    if !crate::bill_memo_carrier::is_terminal_bill_memo(&carrier.bytes, 2) {
        return None;
    }
    let master = named_u32(schema, &carrier.partial, "transaction_id")?;
    let target = named_u32(schema, &carrier.partial, "target_id")?;
    let Value::Date(raw) =
        prefix_value_by_column_name(schema, &carrier.partial, "transaction_date").ok()??
    else {
        return None;
    };
    let date = crate::MaterializedPostingDate::from_raw_minutes(raw.raw_minutes)
        .ok()?
        .accounting_date();
    let header = headers.lookup(crate::EnterprisePostingTransactionType::Bill, master, date)?;
    Some((target, header.source_target?))
}

/// Both terminal shapes must close the same directed chain with reciprocal
/// account references. The nonzero case also requires an unpriced physical
/// memo and an independently attested header pointing to its source leg.
fn is_bill_terminal_carrier(
    carrier: &Enterprise24PartialRecordCandidate,
    family: &[&Enterprise24PartialRecord],
    schema: &RowSchema,
    memo_source: Option<u32>,
    incoming_links: &BTreeMap<u32, usize>,
) -> bool {
    let [first, second] = family else {
        return false;
    };
    let amount_is_empty = match prefix_value_by_column_name(schema, &carrier.partial, "amount_amt")
    {
        Ok(Some(Value::Null)) => true,
        Ok(Some(Value::EnterpriseNumeric(token))) => {
            token.marker == 0x81 && token.digits.is_empty()
        }
        _ => false,
    };
    if !is_bill_kind64_framing(&carrier.bytes)
        || !amount_is_empty
        || !named_null(schema, &carrier.partial, "account_id")
        || named_bool(schema, &carrier.partial, "is_source_bool") != Some(false)
    {
        return false;
    }
    let Some(context) = bill_carrier_context(schema, &carrier.partial) else {
        return false;
    };
    for partial in family
        .iter()
        .map(|record| &record.partial)
        .chain(std::iter::once(&carrier.partial))
    {
        if bill_carrier_context(schema, partial).as_ref() != Some(&context)
            || named_bool(schema, partial, "is_no_post_bool") != Some(false)
            || named_bool(schema, partial, "is_memorized_transaction_bool") != Some(false)
            || named_bool(schema, partial, "is_split_bool") != Some(true)
            || named_bool(schema, partial, "is_arap_bool") != Some(true)
        {
            return false;
        }
    }
    let (source, split) = match (
        named_bool(schema, &first.partial, "is_source_bool"),
        named_bool(schema, &second.partial, "is_source_bool"),
    ) {
        (Some(true), Some(false)) => (first, second),
        (Some(false), Some(true)) => (second, first),
        _ => return false,
    };
    let (Ok(source_row), Ok(split_row)) = (
        MaterializedBillPostingRow::parse(&source.bytes),
        MaterializedBillPostingRow::parse(&split.bytes),
    ) else {
        return false;
    };
    let Some(target) = named_u32(schema, &carrier.partial, "target_id") else {
        return false;
    };
    let supported_amounts =
        if source_row.has_canonical_zero_amount() && split_row.has_canonical_zero_amount() {
            named_null(schema, &carrier.partial, "next_target_id")
        } else {
            memo_source == Some(source_row.target_record_number())
                && source_row.signed_cents() != 0
                && i128::from(source_row.signed_cents()) + i128::from(split_row.signed_cents()) == 0
                && !incoming_links.contains_key(&source_row.target_record_number())
                && incoming_links.get(&split_row.target_record_number()) == Some(&1)
                && incoming_links.get(&target) == Some(&1)
        };
    supported_amounts
        && source_row.account_record_number() != split_row.account_record_number()
        && source_row.target_record_number() != split_row.target_record_number()
        && named_u32(schema, &source.partial, "next_target_id")
            == Some(split_row.target_record_number())
        && named_u32(schema, &split.partial, "next_target_id")
            == named_u32(schema, &carrier.partial, "target_id")
        && named_u32(schema, &source.partial, "sibling_account_id")
            == Some(split_row.account_record_number())
        && named_u32(schema, &split.partial, "sibling_account_id")
            == Some(source_row.account_record_number())
        && named_u32(schema, &carrier.partial, "sibling_account_id")
            == Some(source_row.account_record_number())
}

enum BillCarrierLink {
    Monetary,
    Carrier(u32),
    Invalid,
}

fn attested_bill_carrier_targets(
    carriers: &[Enterprise24PartialRecordCandidate],
    records: &[Enterprise24PartialRecord],
    schema: &RowSchema,
    headers: &BTreeSet<u32>,
    memo_sources: &BTreeMap<u32, u32>,
) -> BTreeSet<u32> {
    if carriers.is_empty() {
        return BTreeSet::new();
    }
    let mut record_targets = BTreeMap::<u32, usize>::new();
    let mut incoming_links = BTreeMap::<u32, usize>::new();
    if !memo_sources.is_empty() {
        for row in records
            .iter()
            .map(|r| &r.partial)
            .chain(carriers.iter().map(|r| &r.partial))
        {
            if let Some(next) = named_u32(schema, row, "next_target_id") {
                *incoming_links.entry(next).or_default() += 1;
            }
        }
    }
    let mut by_master = BTreeMap::<u32, Vec<&Enterprise24PartialRecord>>::new();
    for record in records {
        if let Some(target) = named_u32(schema, &record.partial, "target_id") {
            *record_targets.entry(target).or_default() += 1;
        }
        if let Some(master) = named_u32(schema, &record.partial, "transaction_id") {
            by_master.entry(master).or_default().push(record);
        }
    }
    let families = by_master
        .iter()
        .filter_map(|(&master, family)| {
            headers
                .contains(&master)
                .then(|| attested_bill_carrier_family(family, schema))
                .flatten()
                .map(|family| (master, family))
        })
        .collect::<BTreeMap<_, _>>();
    let mut indexed = BTreeMap::<u32, Option<&Enterprise24PartialRecordCandidate>>::new();
    let mut carrier_counts = BTreeMap::<u32, usize>::new();
    for carrier in carriers {
        if let Some(master) = named_u32(schema, &carrier.partial, "transaction_id") {
            *carrier_counts.entry(master).or_default() += 1;
        }
        if let Some(target) = named_u32(schema, &carrier.partial, "target_id") {
            indexed
                .entry(target)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(carrier));
        }
    }
    let mut terminal_targets = BTreeSet::new();
    let nodes = indexed
        .into_iter()
        .filter_map(|(target, carrier)| {
            let carrier = carrier?;
            if record_targets.contains_key(&target) {
                return None;
            }
            let master = named_u32(schema, &carrier.partial, "transaction_id")?;
            if headers.contains(&master)
                && carrier_counts.get(&master) == Some(&1)
                && by_master.get(&master).is_some_and(|family| {
                    family.iter().all(|record| {
                        named_u32(schema, &record.partial, "target_id")
                            .is_some_and(|id| record_targets.get(&id) == Some(&1))
                    }) && is_bill_terminal_carrier(
                        carrier,
                        family,
                        schema,
                        memo_sources.get(&target).copied(),
                        &incoming_links,
                    )
                })
            {
                terminal_targets.insert(target);
                return None;
            }
            let (_, master, next, sibling) = bill_nonposting_carrier_identity(carrier, schema)?;
            Some((
                target,
                BillCarrierNode {
                    master,
                    next,
                    sibling,
                    context: bill_carrier_context(schema, &carrier.partial)?,
                },
            ))
        })
        .collect::<BTreeMap<_, _>>();
    let links = nodes
        .iter()
        .map(|(&target, node)| {
            let link = match families.get(&node.master) {
                Some(family)
                    if family.context == node.context
                        && family.accounts.contains(&node.sibling) =>
                {
                    if family.targets.contains(&node.next)
                        && record_targets.get(&node.next) == Some(&1)
                    {
                        BillCarrierLink::Monetary
                    } else if nodes.get(&node.next).is_some_and(|next| {
                        next.master == node.master
                            && next.sibling == node.sibling
                            && next.context == node.context
                    }) {
                        BillCarrierLink::Carrier(node.next)
                    } else {
                        BillCarrierLink::Invalid
                    }
                }
                _ => BillCarrierLink::Invalid,
            };
            (target, link)
        })
        .collect::<BTreeMap<_, _>>();
    // Each family and link is checked once. Iterative path memoization shares
    // already checked suffixes and bounds long-chain work to O(N log N).
    let mut classified = BTreeMap::<u32, bool>::new();
    for &start in links.keys() {
        let mut path = Vec::new();
        let mut visited = BTreeSet::new();
        let mut current = start;
        let valid = loop {
            if let Some(&known) = classified.get(&current) {
                break known;
            }
            if !visited.insert(current) {
                break false;
            }
            path.push(current);
            match links.get(&current) {
                Some(BillCarrierLink::Monetary) => break true,
                Some(BillCarrierLink::Carrier(next)) => current = *next,
                _ => break false,
            }
        };
        for target in path {
            classified.insert(target, valid);
        }
    }
    classified
        .into_iter()
        .filter_map(|(target, valid)| valid.then_some(target))
        .chain(terminal_targets)
        .collect()
}

#[cfg(test)]
fn is_attested_bill_nonposting_carrier(
    carrier: &Enterprise24PartialRecordCandidate,
    records: &[Enterprise24PartialRecord],
    schema: &RowSchema,
    headers: &BTreeSet<u32>,
    carriers: &[Enterprise24PartialRecordCandidate],
) -> bool {
    named_u32(schema, &carrier.partial, "target_id").is_some_and(|target| {
        attested_bill_carrier_targets(carriers, records, schema, headers, &BTreeMap::new())
            .contains(&target)
    })
}

fn empty_physical_partial(bytes: &[u8]) -> PartialDecodedRow {
    PartialDecodedRow {
        declared_size: bytes.len(),
        flags: u16::from(bytes.get(2).copied().unwrap_or_default()),
        through_ordinal: 0,
        prefix_values: Vec::new(),
        boolean_values: Vec::new(),
        opaque_middle_len: bytes.len(),
    }
}

type RecordLocation = (u64, u16);

/// A payload-free continuation. Its resolver key becomes a page reference
/// only after the table-local destination is independently retained below.
pub(crate) fn forwarding_locator(bytes: &[u8]) -> Option<RecordLocation> {
    let segment = opensqlany::parse_row_segment(bytes).ok()?;
    if bytes.len() != 9 || segment.declared_len() != bytes.len() || segment.flags() != 0x44 {
        return None;
    }
    let target = segment.next_target()?;
    (target.resolver_key() != 0).then_some((u64::from(target.resolver_key()), target.record_id()))
}

fn consensus_forwarding_locator(candidates: &[Vec<u8>]) -> Option<RecordLocation> {
    let first = forwarding_locator(candidates.first()?)?;
    candidates
        .iter()
        .all(|bytes| forwarding_locator(bytes) == Some(first))
        .then_some(first)
}

fn validate_forwarding_aliases(
    records: &[Enterprise24PartialRecord],
    aliases: &[(RecordLocation, RecordLocation)],
    is_posting: impl Fn(&[u8]) -> bool,
) -> bool {
    if aliases.is_empty() {
        return true;
    }
    let mut retained = BTreeMap::new();
    for record in records {
        if retained
            .insert((record.raw_page_number, record.record_id), &record.bytes)
            .is_some()
        {
            return false;
        }
    }
    let mut sources = BTreeSet::new();
    let mut destinations = BTreeSet::new();
    aliases.iter().all(|(source, destination)| {
        source != destination
            && !retained.contains_key(source)
            && sources.insert(*source)
            && destinations.insert(*destination)
            && retained
                .get(destination)
                .is_some_and(|bytes| forwarding_locator(bytes).is_none() && is_posting(bytes))
    })
}

fn is_r21_bill_external_text_payload(bytes: &[u8]) -> bool {
    let Ok(segment) = opensqlany::parse_row_segment(bytes) else {
        return false;
    };
    let payload = segment.payload();
    segment.declared_len() == bytes.len()
        && segment.flags() == 0
        && payload.iter().any(u8::is_ascii_graphic)
        && payload
            .iter()
            .all(|byte| byte.is_ascii_graphic() || byte.is_ascii_whitespace())
}

/// Collects table-3047 using semantic prefix consensus for e4 accounting rows
/// while retaining kind-64 void companions as exact bounded carriers.
///
/// The caller supplies the policy-attested full catalog schema. E4 rows are
/// decoded only through ordinal 33; later non-Boolean bytes remain opaque.
/// A kind-64 row is accepted only through the independent fixed carrier
/// parser, so it cannot be mistaken for a schema posting row.
pub fn collect_enterprise24_check_prefix_table_rows(
    scan: &EnterpriseTableScan,
    schema: &RowSchema,
    expectation: Enterprise24TableCoverageExpectation,
) -> Result<Enterprise24PartialTableRows, Enterprise24AccountingPipelineError> {
    let policy = enterprise24_r21_partial_table_policy(Enterprise24AccountingTable::CheckLine)
        .expect("Check policy is static");
    if scan.target_table_id != policy.table.id() {
        return Err(Enterprise24AccountingPipelineError::ScanTableMismatch {
            scan_table_id: scan.target_table_id,
            policy_table_id: policy.table.id(),
        });
    }
    if !policy_schema_matches(policy, schema) {
        return Err(Enterprise24AccountingPipelineError::PolicyStorageMismatch {
            table_id: policy.table.id(),
        });
    }
    let through = policy
        .through_ordinal
        .expect("Check prefix policy has a bounded amount ordinal");
    let mut coverage = Enterprise24PartialTableCoverage {
        table_id: policy.table.id(),
        candidate_page_groups: scan.candidate_groups.len() as u64,
        expected_logical_records: Some(expectation.logical_records),
        expected_table_pages: Some(expectation.table_pages),
        expected_external_table_pages: Some(expectation.external_table_pages),
        ..Enterprise24PartialTableCoverage::default()
    };
    let mut records = Vec::new();
    let mut empty_groups = 0_u64;
    for group in &scan.candidate_groups {
        if group.candidates.is_empty() {
            coverage.unresolved_records += 1;
            continue;
        }
        let record_counts: Vec<_> = group
            .candidates
            .iter()
            .map(|candidate| candidate.table_page().record_count())
            .collect();
        if record_counts.iter().all(|&count| count == 0) {
            empty_groups += 1;
            continue;
        }
        let directory =
            candidate_directory_consensus(&record_counts, |candidate_index, record_id| {
                group.candidates[candidate_index]
                    .table_page()
                    .record(record_id)
                    .is_ok()
            });
        coverage.missing_records += directory.agreed_empty_record_ids.len() as u64;
        coverage.candidate_directory_disagreements += directory.disagreement_record_count;
        for record_id in directory.common_record_ids {
            let mut prefix_candidates = Vec::new();
            let mut companion_candidates = Vec::new();
            let mut failure = false;
            for page in &group.candidates {
                let record = page
                    .table_page()
                    .record(record_id)
                    .expect("candidate-directory consensus established presence");
                let bytes = record.bytes().to_vec();
                if let Ok(companion) = MaterializedCheckVoidCompanionCarrier::parse(&bytes) {
                    companion_candidates.push((bytes, companion));
                } else if let Ok(partial) =
                    decode_row_prefix_and_boolean_tail(&bytes, schema, through)
                {
                    prefix_candidates.push(Enterprise24PartialRecordCandidate { bytes, partial });
                } else {
                    failure = true;
                }
            }
            if failure
                || (!prefix_candidates.is_empty() && !companion_candidates.is_empty())
                || (prefix_candidates.len() + companion_candidates.len() != group.candidates.len())
            {
                coverage.decode_failures += 1;
                coverage.unresolved_records += 1;
                continue;
            }
            if let Some((bytes, first)) = companion_candidates.first() {
                if !companion_candidates
                    .iter()
                    .skip(1)
                    .all(|(_, candidate)| candidate == first)
                {
                    coverage.unresolved_records += 1;
                    continue;
                }
                coverage.resolved_records += 1;
                coverage.non_row_artifacts += 1;
                records.push(Enterprise24PartialRecord {
                    raw_page_number: group.raw_page_number,
                    record_id,
                    bytes: bytes.clone(),
                    partial: PartialDecodedRow {
                        declared_size: bytes.len(),
                        flags: u16::from(bytes[2]),
                        through_ordinal: 0,
                        prefix_values: Vec::new(),
                        boolean_values: Vec::new(),
                        opaque_middle_len: bytes.len(),
                    },
                });
                continue;
            }
            let Some(first) = resolve_enterprise24_partial_record_candidates(&prefix_candidates)
            else {
                coverage.unresolved_records += 1;
                continue;
            };
            coverage.resolved_records += 1;
            records.push(Enterprise24PartialRecord {
                raw_page_number: group.raw_page_number,
                record_id,
                bytes: first.bytes,
                partial: first.partial,
            });
        }
    }
    // A unanimously empty directory contributes no logical rows. Keep its
    // observed page count and certify only one surplus, with every expected
    // row resolved on exactly the catalogued number of nonempty pages.
    let expected_pages =
        u64::from(expectation.table_pages) + u64::from(expectation.external_table_pages);
    if empty_groups == 1
        && coverage.candidate_page_groups == expected_pages + empty_groups
        && coverage.resolved_records > 0
        && coverage.resolved_records == expectation.logical_records
        && coverage.unresolved_records == 0
        && coverage.decode_failures == 0
        && coverage.candidate_directory_disagreements == 0
    {
        coverage.certified_empty_surplus_page_groups = 1;
    }
    Ok(Enterprise24PartialTableRows {
        policy,
        records,
        coverage,
    })
}

/// Collects table-3078 carriers using exact candidate-byte consensus.
///
/// General Journal source and auxiliary classifications depend on relations
/// between rows, so semantic parsing occurs only after the complete logical
/// collection is available to the pipeline.  Unlike a schema-prefix path,
/// opaque candidate tails cannot choose a winner: every candidate carrier
/// must be byte-identical.
pub fn collect_enterprise24_general_journal_table_rows(
    scan: &EnterpriseTableScan,
    expectation: Enterprise24TableCoverageExpectation,
) -> Result<Enterprise24PartialTableRows, Enterprise24AccountingPipelineError> {
    let policy =
        enterprise24_r21_partial_table_policy(Enterprise24AccountingTable::GeneralJournalLine)
            .expect("General Journal policy is static");
    if scan.target_table_id != policy.table.id() {
        return Err(Enterprise24AccountingPipelineError::ScanTableMismatch {
            scan_table_id: scan.target_table_id,
            policy_table_id: policy.table.id(),
        });
    }
    let mut coverage = Enterprise24PartialTableCoverage {
        table_id: policy.table.id(),
        candidate_page_groups: scan.candidate_groups.len() as u64,
        expected_logical_records: Some(expectation.logical_records),
        expected_table_pages: Some(expectation.table_pages),
        expected_external_table_pages: Some(expectation.external_table_pages),
        ..Enterprise24PartialTableCoverage::default()
    };
    let mut records = Vec::new();
    let mut aliases = Vec::new();
    let mut zero_slot_groups = 0_u64;
    for group in &scan.candidate_groups {
        let counts = group
            .candidates
            .iter()
            .map(|page| page.table_page().record_count())
            .collect::<Vec<_>>();
        let directory = candidate_directory_consensus(&counts, |candidate, record| {
            group.candidates[candidate]
                .table_page()
                .record(record)
                .is_ok()
        });
        coverage.missing_records += directory.agreed_empty_record_ids.len() as u64;
        coverage.candidate_directory_disagreements += directory.disagreement_record_count;
        if !counts.is_empty() && counts.iter().all(|&count| count == 0) {
            zero_slot_groups += 1;
        }
        for record_id in directory.common_record_ids {
            let bytes = group
                .candidates
                .iter()
                .map(|page| {
                    page.table_page()
                        .record(record_id)
                        .expect("candidate-directory consensus established presence")
                        .bytes()
                        .to_vec()
                })
                .collect::<Vec<_>>();
            let Some(first) = bytes.first() else {
                coverage.unresolved_records += 1;
                continue;
            };
            if !bytes.iter().skip(1).all(|candidate| candidate == first) {
                coverage.unresolved_records += 1;
                continue;
            }
            if let Some(destination) = forwarding_locator(first) {
                aliases.push(((group.raw_page_number, record_id), destination));
                continue;
            }
            coverage.resolved_records += 1;
            records.push(Enterprise24PartialRecord {
                raw_page_number: group.raw_page_number,
                record_id,
                bytes: first.clone(),
                partial: PartialDecodedRow {
                    declared_size: first.len(),
                    flags: u16::from(first.get(2).copied().unwrap_or_default()),
                    through_ordinal: 0,
                    prefix_values: Vec::new(),
                    boolean_values: Vec::new(),
                    opaque_middle_len: first.len(),
                },
            });
        }
    }
    if validate_forwarding_aliases(&records, &aliases, |bytes| {
        crate::MaterializedGeneralJournalPostingRow::parse(bytes).is_ok()
    }) {
        coverage.forwarding_alias_records = aliases.len() as u64;
        coverage.non_row_artifacts += aliases.len() as u64;
    } else {
        coverage.decode_failures += aliases.len() as u64;
        coverage.unresolved_records += aliases.len() as u64;
    }
    let expected_pages =
        u64::from(expectation.table_pages) + u64::from(expectation.external_table_pages);
    if coverage.candidate_page_groups == expected_pages + 1
        && zero_slot_groups > 0
        && coverage.resolved_records > 0
        && coverage.resolved_records == expectation.logical_records
        && coverage.unresolved_records == 0
        && coverage.decode_failures == 0
        && coverage.candidate_directory_disagreements == 0
    {
        coverage.certified_empty_surplus_page_groups = 1;
    }
    Ok(Enterprise24PartialTableRows {
        policy,
        records,
        coverage,
    })
}

/// Collects exact General Journal header witnesses from byte-identical candidates.
///
/// The headers are used only to corroborate the separate family-64 metadata
/// grammar; they are not decoded into ledger postings.
pub fn collect_enterprise24_general_journal_header_metadata_witnesses(
    scan: &EnterpriseTableScan,
) -> Result<Vec<GeneralJournalHeaderMetadataWitness>, Enterprise24AccountingPipelineError> {
    let table_id = Enterprise24AccountingTable::GeneralJournalHeader.id();
    if scan.target_table_id != table_id {
        return Err(Enterprise24AccountingPipelineError::ScanTableMismatch {
            scan_table_id: scan.target_table_id,
            policy_table_id: table_id,
        });
    }
    let mut witnesses = Vec::new();
    for group in &scan.candidate_groups {
        let counts = group
            .candidates
            .iter()
            .map(|page| page.table_page().record_count())
            .collect::<Vec<_>>();
        let directory = candidate_directory_consensus(&counts, |candidate, record| {
            group.candidates[candidate]
                .table_page()
                .record(record)
                .is_ok()
        });
        if directory.disagreement_record_count != 0 {
            return Err(Enterprise24AccountingPipelineError::HeaderWitnessConsensusFailed);
        }
        for record_id in directory.common_record_ids {
            let candidates = group
                .candidates
                .iter()
                .map(|page| {
                    page.table_page()
                        .record(record_id)
                        .expect("candidate-directory consensus established presence")
                        .bytes()
                })
                .collect::<Vec<_>>();
            let Some(first) = candidates.first() else {
                return Err(Enterprise24AccountingPipelineError::HeaderWitnessConsensusFailed);
            };
            if !candidates
                .iter()
                .skip(1)
                .all(|candidate| *candidate == *first)
            {
                return Err(Enterprise24AccountingPipelineError::HeaderWitnessConsensusFailed);
            }
            let has_header_framing = first.len() >= 23
                && first.get(0..2).is_some_and(|declared| {
                    u16::from_le_bytes([declared[0], declared[1]]) as usize == first.len()
                })
                && first.get(2) == Some(&crate::MATERIALIZED_GENERAL_JOURNAL_FLAGS)
                && first.get(3) == Some(&crate::MATERIALIZED_GENERAL_JOURNAL_ROW_KIND)
                && first.get(4..7) == Some(&[0xa7, 0xfe, 0][..]);
            if !has_header_framing {
                continue;
            }
            let witness = GeneralJournalHeaderMetadataWitness::parse(first)
                .map_err(|_| Enterprise24AccountingPipelineError::HeaderWitnessParseFailed)?;
            witnesses.push(witness);
        }
    }
    Ok(witnesses)
}

/// Structured evidence returned by the production scaffold.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Enterprise24AccountingCoverageDiagnostics {
    /// Coverage for every required Account/posting table policy.
    pub tables: BTreeMap<u32, Enterprise24PartialTableCoverage>,
    /// Number of account candidates presented to the Account adapter.
    pub account_candidates: u64,
    /// Number of selected normalized Account rows.
    pub normalized_accounts: u64,
    /// Lifecycle-excluded physical Account rows retained in coverage evidence.
    pub excluded_accounts: u64,
    /// Number of recognized posting candidates presented to the posting adapter.
    pub posting_candidates: u64,
    /// Number of normalized nonzero postings.
    pub normalized_postings: u64,
    /// Number of closed non-posting dispositions.
    pub excluded_postings: u64,
    /// Reportable journal lines with an unsupported or unresolved document number or memo.
    pub journal_details_unavailable: u64,
    /// Reportable journal lines with an unconfirmed name role or unresolved name reference.
    pub journal_names_unresolved: u64,
    /// Reportable Bill, vendor Credit and Bill Pmt-Check lines with an unverified number or memo.
    pub bill_details_unavailable: u64,
    /// Reportable bill-family lines whose vendor could not be established.
    pub bill_names_unresolved: u64,
    /// Reportable Deposit or Check lines with an unverified document number or memo.
    pub bank_details_unavailable: u64,
    /// Reportable Deposit or Check lines whose name reference could not be established.
    pub bank_names_unresolved: u64,
    /// Fail-closed reasons, deliberately free of application-row contents.
    pub blockers: Vec<Enterprise24AccountingPipelineBlocker>,
}

/// A concise, machine-actionable reason final construction is unavailable.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[allow(missing_docs)] // Fields repeat the documented blocker payload.
pub enum Enterprise24AccountingPipelineBlocker {
    /// A required table has no current production row-layout policy.
    UnsupportedTable { table_id: u32 },
    /// The supplied recovered catalog did not match the Enterprise 24 R21 manifest.
    SchemaManifestValidationFailed,
    /// The supplied row schema differs from the sole table policy storage layout.
    SchemaStorageMismatch { table_id: u32 },
    /// Candidate consensus or partial decode coverage was incomplete.
    IncompleteTableCoverage { table_id: u32 },
    /// More than one supplied table census claimed the same table identity.
    DuplicateTableCoverage { table_id: u32 },
    /// A row collection's decoder policy did not attest the same table as its coverage.
    TablePolicyCoverageMismatch {
        policy_table_id: u32,
        coverage_table_id: u32,
    },
    /// More than one physical Account row claimed the same record number.
    DuplicateAccountRecordNumber { record_number: u32 },
    /// An Account row could not be normalized from its bounded evidence.
    AccountAdaptationFailed { page: u64, record: u16 },
    /// A posting row could not be normalized from its bounded evidence.
    PostingAdaptationFailed {
        table_id: u32,
        page: u64,
        record: u16,
    },
    /// A normalized posting referenced no resolved Account identity.
    PostingAccountIdentityUnavailable {
        table_id: u32,
        page: u64,
        record: u16,
    },
    /// A complete physical posting-family census did not balance by master.
    UnbalancedPostingMasters { table_id: u32 },
    /// Every attested strategy for a posting family rejected its complete
    /// evidence; this is not itself a claim that its monetary masters failed.
    PostingStrategyRejected { table_id: u32 },
    /// The final normalized ledger rejected a structural invariant.
    LedgerContractRejected,
}

/// Full scaffold result. The reportable ledger is present only after every
/// required family completed and the contract boundaries accepted it.
#[derive(Debug)]
pub struct Enterprise24AccountingPipelineResult {
    /// Sanitized table and normalization coverage.
    pub diagnostics: Enterprise24AccountingCoverageDiagnostics,
    /// A complete normalized ledger, never a partial accounting result.
    pub ledger: Option<Ledger>,
}

/// Normalize consensus-resolved partial tables into a ledger when and only
/// when every required family passes its evidence gates.
/// Use [`build_enterprise24_accounting_pipeline_with_metadata`] for same-file
/// name, document number and memo lookups.
pub fn build_enterprise24_accounting_pipeline(
    snapshot: SourceSnapshotId,
    catalog_columns: &[SysColumn],
    account_rows: &Enterprise24PartialTableRows,
    posting_rows: &[Enterprise24PartialTableRows],
    schemas: &BTreeMap<u32, RowSchema>,
) -> Enterprise24AccountingPipelineResult {
    build_enterprise24_accounting_pipeline_with_general_journal_header_witnesses(
        snapshot,
        catalog_columns,
        account_rows,
        posting_rows,
        schemas,
        &[],
    )
}

/// Builds the accounting pipeline with consensus table-3076 header context.
/// These witnesses classify journal carriers. Display-name and document
/// lookups are supplied separately by [`PostingMetadata`].
pub fn build_enterprise24_accounting_pipeline_with_general_journal_header_witnesses(
    snapshot: SourceSnapshotId,
    catalog_columns: &[SysColumn],
    account_rows: &Enterprise24PartialTableRows,
    posting_rows: &[Enterprise24PartialTableRows],
    schemas: &BTreeMap<u32, RowSchema>,
    general_journal_header_witnesses: &[GeneralJournalHeaderMetadataWitness],
) -> Enterprise24AccountingPipelineResult {
    build_enterprise24_accounting_pipeline_with_metadata(
        snapshot,
        catalog_columns,
        account_rows,
        posting_rows,
        schemas,
        general_journal_header_witnesses,
        &PostingMetadata::default(),
    )
}

/// Descriptive fields from the posting scan and name lists of one snapshot.
#[derive(Default)]
pub struct PostingMetadata {
    names: crate::GeneralJournalNameIndex,
    headers: crate::GeneralJournalHeaderIndex,
    bill_headers: crate::bill_documents::BillHeaderIndex,
    bill_lines: crate::bill_line_index::BillLineIndex,
    bank_lines: crate::bank_line_index::BankLineIndex,
    check_headers: crate::check_documents::CheckHeaderIndex,
    check_split_links: crate::check_split_links::CheckSplitLinks,
}

impl PostingMetadata {
    /// Collect Bill rows that need header context. A memo-only terminal on a
    /// nonzero Bill requires the posted header and its source target from
    /// the same snapshot, in addition to the physical master witnesses.
    pub fn collect_bill_table_rows_with_headers(
        &self,
        scan: &EnterpriseTableScan,
        schema: &RowSchema,
        header_scan: &EnterpriseTableScan,
        expectation: Enterprise24TableCoverageExpectation,
    ) -> Result<Enterprise24PartialTableRows, Enterprise24AccountingPipelineError> {
        let masters = collect_enterprise24_bill_header_master_witnesses(header_scan)?;
        collect_bill_rows_with_header_evidence(
            scan,
            schema,
            &masters,
            Some(&self.bill_headers),
            expectation,
        )
    }

    /// Reads the metadata from the same scan and catalogs used to select the posting lines.
    pub fn from_store(
        store: &opensqlany::PageStore,
        key: crate::EnterprisePageTransformKey,
        scan: &crate::EnterpriseTableStoreScan,
        tables: &crate::MaterializedSysTableCollection,
        columns: &[SysColumn],
    ) -> Self {
        let check_headers =
            crate::check_documents::CheckHeaderIndex::from_scan(scan, tables, columns);
        let check_split_links = crate::check_split_links::CheckSplitLinks::from_scan(
            scan,
            tables,
            columns,
            &check_headers,
        );
        Self {
            names: crate::GeneralJournalNameIndex::from_store(store, key, scan, tables, columns),
            headers: crate::GeneralJournalHeaderIndex::from_scan(scan, tables, columns),
            bill_headers: crate::bill_documents::BillHeaderIndex::from_scan(scan, tables, columns),
            bill_lines: crate::bill_line_index::BillLineIndex::from_scan(scan, tables, columns),
            bank_lines: crate::bank_line_index::BankLineIndex::from_scan(scan, tables, columns),
            check_headers,
            check_split_links,
        }
    }
}

/// Builds the ledger with descriptive fields and header witnesses from the same snapshot.
pub fn build_enterprise24_accounting_pipeline_with_metadata(
    snapshot: SourceSnapshotId,
    catalog_columns: &[SysColumn],
    account_rows: &Enterprise24PartialTableRows,
    posting_rows: &[Enterprise24PartialTableRows],
    schemas: &BTreeMap<u32, RowSchema>,
    general_journal_header_witnesses: &[GeneralJournalHeaderMetadataWitness],
    metadata: &PostingMetadata,
) -> Enterprise24AccountingPipelineResult {
    let mut diagnostics = Enterprise24AccountingCoverageDiagnostics::default();
    if validate_enterprise24_r21_schema_manifest(catalog_columns).is_err() {
        diagnostics
            .blockers
            .push(Enterprise24AccountingPipelineBlocker::SchemaManifestValidationFailed);
    }
    add_table_coverage(
        &mut diagnostics,
        account_rows.policy.table.id(),
        &account_rows.coverage,
    );
    for rows in posting_rows {
        add_table_coverage(&mut diagnostics, rows.policy.table.id(), &rows.coverage);
    }
    for policy in ENTERPRISE24_R21_PARTIAL_TABLE_POLICIES {
        let Some(coverage) = diagnostics.tables.get(&policy.table.id()) else {
            diagnostics
                .blockers
                .push(Enterprise24AccountingPipelineBlocker::UnsupportedTable {
                    table_id: policy.table.id(),
                });
            continue;
        };
        if policy.status != Enterprise24PartialPolicyStatus::Partial {
            diagnostics
                .blockers
                .push(Enterprise24AccountingPipelineBlocker::UnsupportedTable {
                    table_id: policy.table.id(),
                });
        } else if !coverage.complete() {
            diagnostics.blockers.push(
                Enterprise24AccountingPipelineBlocker::IncompleteTableCoverage {
                    table_id: policy.table.id(),
                },
            );
        }
        if let (Some(_storage), Some(schema)) = (policy.storage, schemas.get(&policy.table.id()))
            && !policy_schema_matches(policy, schema)
        {
            diagnostics.blockers.push(
                Enterprise24AccountingPipelineBlocker::SchemaStorageMismatch {
                    table_id: policy.table.id(),
                },
            );
        }
    }

    let Some(account_schema) = schemas.get(&Enterprise24AccountingTable::AccountUser.id()) else {
        diagnostics.blockers.push(
            Enterprise24AccountingPipelineBlocker::IncompleteTableCoverage {
                table_id: Enterprise24AccountingTable::AccountUser.id(),
            },
        );
        return Enterprise24AccountingPipelineResult {
            diagnostics,
            ledger: None,
        };
    };
    diagnostics.account_candidates = account_rows.records.len() as u64;
    // Pass one establishes the physical-record-number -> ordinary ListID map.
    let mut identity_map = BTreeMap::new();
    for record in &account_rows.records {
        let identity = match MaterializedAccountRow::parse(&record.bytes) {
            Ok(identity) => identity,
            Err(_) => {
                diagnostics.blockers.push(
                    Enterprise24AccountingPipelineBlocker::AccountAdaptationFailed {
                        page: record.raw_page_number,
                        record: record.record_id,
                    },
                );
                continue;
            }
        };
        let id = match AccountId::new(identity.ordinary_list_id()) {
            Ok(id) => id,
            Err(_) => {
                diagnostics.blockers.push(
                    Enterprise24AccountingPipelineBlocker::AccountAdaptationFailed {
                        page: record.raw_page_number,
                        record: record.record_id,
                    },
                );
                continue;
            }
        };
        let record_number = identity.record_number();
        if identity_map.contains_key(&record_number) {
            diagnostics.blockers.push(
                Enterprise24AccountingPipelineBlocker::DuplicateAccountRecordNumber {
                    record_number,
                },
            );
            continue;
        }
        identity_map.insert(record_number, id);
    }

    // Pass two resolves parent references only after every identity is known.
    let mut accounts = Vec::new();
    for record in &account_rows.records {
        let identity = match MaterializedAccountRow::parse(&record.bytes) {
            Ok(identity) => identity,
            Err(_) => continue,
        };
        match decode_schema_account_row_partial(
            &record.partial,
            account_schema,
            identity,
            AccountRowStateEvidence { internal: false },
            |record_number| identity_map.get(&record_number).cloned(),
            resolve_enterprise24_account_type18,
        ) {
            Ok(Some(row)) => accounts.push(row.account),
            Ok(None) => diagnostics.excluded_accounts += 1,
            Err(_) => diagnostics.blockers.push(
                Enterprise24AccountingPipelineBlocker::AccountAdaptationFailed {
                    page: record.raw_page_number,
                    record: record.record_id,
                },
            ),
        }
    }
    diagnostics.normalized_accounts = accounts.len() as u64;

    let mut dispositions = Vec::new();
    for rows in posting_rows {
        let table = rows.policy.table;
        if !table.is_posting_table()
            || rows.policy.status == Enterprise24PartialPolicyStatus::Unsupported
        {
            continue;
        }
        if table == Enterprise24AccountingTable::GeneralJournalLine {
            let carriers = match classify_materialized_general_journal_rows_with_header_witnesses(
                &rows
                    .records
                    .iter()
                    .map(|record| record.bytes.clone())
                    .collect::<Vec<_>>(),
                general_journal_header_witnesses,
            ) {
                Ok(carriers) if carriers.len() == rows.records.len() => carriers,
                Err(_) => {
                    diagnostics.blockers.push(
                        Enterprise24AccountingPipelineBlocker::PostingAdaptationFailed {
                            table_id: table.id(),
                            page: 0,
                            record: 0,
                        },
                    );
                    continue;
                }
                Ok(_) => {
                    diagnostics.blockers.push(
                        Enterprise24AccountingPipelineBlocker::PostingAdaptationFailed {
                            table_id: table.id(),
                            page: 0,
                            record: 0,
                        },
                    );
                    continue;
                }
            };
            let mut balances = BTreeMap::<u64, i128>::new();
            for carrier in &carriers {
                if let MaterializedGeneralJournalDisposition::Posting(row) = carrier {
                    *balances
                        .entry(u64::from(row.master_record_number()))
                        .or_default() += i128::from(row.signed_cents());
                }
            }
            if balances.values().any(|balance| *balance != 0) {
                diagnostics.blockers.push(
                    Enterprise24AccountingPipelineBlocker::UnbalancedPostingMasters {
                        table_id: table.id(),
                    },
                );
            }
            for (record, carrier) in rows.records.iter().zip(&carriers) {
                diagnostics.posting_candidates += 1;
                match normalized_general_journal_disposition(
                    carrier,
                    record,
                    &identity_map,
                    rows.policy.version,
                    metadata,
                    &mut diagnostics,
                ) {
                    Ok(PostingDisposition::Posting(posting)) => {
                        diagnostics.normalized_postings += 1;
                        dispositions.push(PostingDisposition::Posting(posting));
                    }
                    Ok(PostingDisposition::Excluded(exclusion)) => {
                        diagnostics.excluded_postings += 1;
                        dispositions.push(PostingDisposition::Excluded(exclusion));
                    }
                    Err(_) => diagnostics.blockers.push(
                        Enterprise24AccountingPipelineBlocker::PostingAdaptationFailed {
                            table_id: table.id(),
                            page: record.raw_page_number,
                            record: record.record_id,
                        },
                    ),
                }
            }
            continue;
        }
        if table == Enterprise24AccountingTable::CheckLine {
            let selected = schemas.get(&table.id()).ok_or(()).and_then(|schema| {
                let links = &metadata.check_split_links;
                try_materialized_check_dispositions(rows, schema, &identity_map, links)
                    .or_else(|_| try_partial_check_dispositions(rows, schema, &identity_map, links))
            });
            diagnostics.posting_candidates += rows.records.len() as u64;
            match selected {
                Ok(selected) => {
                    // Both Check strategies retain one disposition per input slot, in order.
                    for (record, mut disposition) in rows.records.iter().zip(selected) {
                        enrich_bank_disposition(
                            table,
                            record,
                            &mut disposition,
                            metadata,
                            &mut diagnostics,
                        );
                        match &disposition {
                            PostingDisposition::Posting(_) => diagnostics.normalized_postings += 1,
                            PostingDisposition::Excluded(_) => diagnostics.excluded_postings += 1,
                        }
                        dispositions.push(disposition);
                    }
                }
                Err(()) => {
                    diagnostics.blockers.push(
                        Enterprise24AccountingPipelineBlocker::PostingStrategyRejected {
                            table_id: table.id(),
                        },
                    );
                    for record in &rows.records {
                        diagnostics.blockers.push(
                            Enterprise24AccountingPipelineBlocker::PostingAdaptationFailed {
                                table_id: table.id(),
                                page: record.raw_page_number,
                                record: record.record_id,
                            },
                        );
                    }
                }
            }
            continue;
        }
        if table == Enterprise24AccountingTable::BillLine {
            let lifecycle = match bill_lifecycle_states(&rows.records, schemas.get(&table.id())) {
                Ok(states) => states,
                Err(()) => {
                    diagnostics.blockers.push(
                        Enterprise24AccountingPipelineBlocker::PostingStrategyRejected {
                            table_id: table.id(),
                        },
                    );
                    continue;
                }
            };

            if validate_materialized_bill_zero_families(&rows.records).is_err() {
                diagnostics.blockers.push(
                    Enterprise24AccountingPipelineBlocker::PostingStrategyRejected {
                        table_id: table.id(),
                    },
                );
                continue;
            }
            let mut balances = BTreeMap::<u64, i128>::new();
            for record in &rows.records {
                match MaterializedBillPostingRow::parse(&record.bytes) {
                    Ok(row) if !row.has_canonical_zero_amount() => {
                        *balances
                            .entry(u64::from(row.master_record_number()))
                            .or_default() += i128::from(row.signed_cents());
                    }
                    Ok(_) => {}
                    Err(_) => diagnostics.blockers.push(
                        Enterprise24AccountingPipelineBlocker::PostingAdaptationFailed {
                            table_id: table.id(),
                            page: record.raw_page_number,
                            record: record.record_id,
                        },
                    ),
                }
            }
            if balances.values().any(|balance| *balance != 0) {
                diagnostics.blockers.push(
                    Enterprise24AccountingPipelineBlocker::UnbalancedPostingMasters {
                        table_id: table.id(),
                    },
                );
            }
            for record in &rows.records {
                diagnostics.posting_candidates += 1;
                let adaptation = MaterializedBillPostingRow::parse(&record.bytes)
                    .map_err(|_| ())
                    .and_then(|row| {
                        let adaptation =
                            adapt_materialized_bill_posting_row(&row).map_err(|_| ())?;
                        if !identity_map.contains_key(&row.account_record_number()) {
                            return Err(());
                        }
                        let (no_post, memorized) =
                            lifecycle.get(&row.master_record_number()).ok_or(())?;
                        Ok(if *no_post {
                            EnterprisePostingAdaptation::Excluded(
                                EnterprisePostingExclusion::NoPost {
                                    target_id: u64::from(row.target_record_number()),
                                    transaction_id: u64::from(row.master_record_number()),
                                },
                            )
                        } else if *memorized {
                            EnterprisePostingAdaptation::Excluded(
                                EnterprisePostingExclusion::MemorizedTransaction {
                                    target_id: u64::from(row.target_record_number()),
                                    transaction_id: u64::from(row.master_record_number()),
                                },
                            )
                        } else {
                            adaptation
                        })
                    });
                match adaptation {
                    Ok(adaptation) => match normalized_bill_disposition(
                        table,
                        record,
                        adaptation,
                        &identity_map,
                        rows.policy.version,
                        metadata,
                        &mut diagnostics,
                    ) {
                        Ok(PostingDisposition::Posting(posting)) => {
                            diagnostics.normalized_postings += 1;
                            dispositions.push(PostingDisposition::Posting(posting));
                        }
                        Ok(PostingDisposition::Excluded(exclusion)) => {
                            diagnostics.excluded_postings += 1;
                            dispositions.push(PostingDisposition::Excluded(exclusion));
                        }
                        Err(NormalizationFailure::MissingAccountIdentity) => diagnostics
                            .blockers
                            .push(
                                Enterprise24AccountingPipelineBlocker::PostingAccountIdentityUnavailable {
                                    table_id: table.id(),
                                    page: record.raw_page_number,
                                    record: record.record_id,
                                },
                            ),
                        Err(NormalizationFailure::Other) => diagnostics.blockers.push(
                            Enterprise24AccountingPipelineBlocker::PostingAdaptationFailed {
                                table_id: table.id(),
                                page: record.raw_page_number,
                                record: record.record_id,
                            },
                        ),
                    },
                    Err(()) => diagnostics.blockers.push(
                        Enterprise24AccountingPipelineBlocker::PostingAdaptationFailed {
                            table_id: table.id(),
                            page: record.raw_page_number,
                            record: record.record_id,
                        },
                    ),
                }
            }
            continue;
        }
        let Some(schema) = schemas.get(&table.id()) else {
            diagnostics.blockers.push(
                Enterprise24AccountingPipelineBlocker::IncompleteTableCoverage {
                    table_id: table.id(),
                },
            );
            continue;
        };
        if table == Enterprise24AccountingTable::BillPaymentCheckLine
            && validate_partial_zero_families(table, &rows.records, schema, &BTreeSet::new())
                .is_err()
        {
            diagnostics.blockers.push(
                Enterprise24AccountingPipelineBlocker::PostingStrategyRejected {
                    table_id: table.id(),
                },
            );
            continue;
        }
        if table == Enterprise24AccountingTable::DepositLine {
            let headers = match deposit_nonposting_header_record_ids(&rows.records, schema) {
                Ok(headers) => headers,
                Err(()) => {
                    diagnostics.blockers.push(
                        Enterprise24AccountingPipelineBlocker::PostingAdaptationFailed {
                            table_id: table.id(),
                            page: 0,
                            record: 0,
                        },
                    );
                    continue;
                }
            };
            // Only the independently proven header topologies may skip
            // monetary-row validation; unknown carriers remain failures.
            if validate_partial_zero_families(table, &rows.records, schema, &headers).is_err() {
                diagnostics.blockers.push(
                    Enterprise24AccountingPipelineBlocker::PostingStrategyRejected {
                        table_id: table.id(),
                    },
                );
                continue;
            }
            match validate_deposit_master_balances(&rows.records, schema, &headers) {
                Ok(()) => {}
                Err(DepositTableValidationError::Adaptation) => {
                    diagnostics.blockers.push(
                        Enterprise24AccountingPipelineBlocker::PostingAdaptationFailed {
                            table_id: table.id(),
                            page: 0,
                            record: 0,
                        },
                    );
                    continue;
                }
                Err(DepositTableValidationError::Unbalanced) => {
                    diagnostics.blockers.push(
                        Enterprise24AccountingPipelineBlocker::UnbalancedPostingMasters {
                            table_id: table.id(),
                        },
                    );
                    continue;
                }
            }
            for record in &rows.records {
                diagnostics.posting_candidates += 1;
                if headers.contains(&(record.raw_page_number, record.record_id)) {
                    match deposit_nonposting_header_disposition(record, rows.policy.version) {
                        Ok(disposition) => {
                            diagnostics.excluded_postings += 1;
                            dispositions.push(disposition);
                        }
                        Err(()) => diagnostics.blockers.push(
                            Enterprise24AccountingPipelineBlocker::PostingAdaptationFailed {
                                table_id: table.id(),
                                page: record.raw_page_number,
                                record: record.record_id,
                            },
                        ),
                    }
                    continue;
                }
                match adapt_enterprise_posting_row_partial(table, schema, &record.partial) {
                    Ok(adaptation) => match normalized_disposition(
                        table,
                        record,
                        adaptation,
                        &identity_map,
                        rows.policy.version,
                    ) {
                        Ok(mut disposition) => {
                            enrich_bank_disposition(table, record, &mut disposition, metadata, &mut diagnostics);
                            match &disposition {
                                PostingDisposition::Posting(_) => diagnostics.normalized_postings += 1,
                                PostingDisposition::Excluded(_) => diagnostics.excluded_postings += 1,
                            }
                            dispositions.push(disposition);
                        }
                        Err(NormalizationFailure::MissingAccountIdentity) => diagnostics.blockers.push(
                            Enterprise24AccountingPipelineBlocker::PostingAccountIdentityUnavailable {
                                table_id: table.id(),
                                page: record.raw_page_number,
                                record: record.record_id,
                            },
                        ),
                        Err(NormalizationFailure::Other) => diagnostics.blockers.push(
                            Enterprise24AccountingPipelineBlocker::PostingAdaptationFailed {
                                table_id: table.id(),
                                page: record.raw_page_number,
                                record: record.record_id,
                            },
                        ),
                    },
                    Err(_) => diagnostics.blockers.push(
                        Enterprise24AccountingPipelineBlocker::PostingAdaptationFailed {
                            table_id: table.id(),
                            page: record.raw_page_number,
                            record: record.record_id,
                        },
                    ),
                }
            }
            continue;
        }
        for record in &rows.records {
            diagnostics.posting_candidates += 1;
            match adapt_enterprise_posting_row_partial(table, schema, &record.partial) {
                Ok(adaptation) => match normalized_bill_disposition(
                    table,
                    record,
                    adaptation,
                    &identity_map,
                    rows.policy.version,
                    metadata,
                    &mut diagnostics,
                ) {
                    Ok(PostingDisposition::Posting(posting)) => {
                        diagnostics.normalized_postings += 1;
                        dispositions.push(PostingDisposition::Posting(posting));
                    }
                    Ok(PostingDisposition::Excluded(exclusion)) => {
                        diagnostics.excluded_postings += 1;
                        dispositions.push(PostingDisposition::Excluded(exclusion));
                    }
                    Err(NormalizationFailure::MissingAccountIdentity) => diagnostics.blockers.push(
                        Enterprise24AccountingPipelineBlocker::PostingAccountIdentityUnavailable {
                            table_id: table.id(),
                            page: record.raw_page_number,
                            record: record.record_id,
                        },
                    ),
                    Err(NormalizationFailure::Other) => diagnostics.blockers.push(
                        Enterprise24AccountingPipelineBlocker::PostingAdaptationFailed {
                            table_id: table.id(),
                            page: record.raw_page_number,
                            record: record.record_id,
                        },
                    ),
                },
                Err(_) => diagnostics.blockers.push(
                    Enterprise24AccountingPipelineBlocker::PostingAdaptationFailed {
                        table_id: table.id(),
                        page: record.raw_page_number,
                        record: record.record_id,
                    },
                ),
            }
        }
    }
    diagnostics.blockers.sort();
    diagnostics.blockers.dedup();
    if !diagnostics.blockers.is_empty() {
        return Enterprise24AccountingPipelineResult {
            diagnostics,
            ledger: None,
        };
    }

    let account_coverage = CompleteCoverage::new(
        diagnostics.normalized_accounts,
        diagnostics.normalized_accounts,
    )
    .expect("identical counts");
    let posting_coverage = CompleteCoverage::new(
        diagnostics.posting_candidates,
        diagnostics.posting_candidates,
    )
    .expect("identical counts");
    let accounts = match DecodedAccounts::new(
        snapshot.clone(),
        DecoderIdentity::new("enterprise24-r21-account-pipeline-v1").expect("literal"),
        accounts,
        account_coverage,
    ) {
        Ok(value) => value,
        Err(_) => return rejected_result(diagnostics),
    };
    let postings = match DecodedPostings::new(
        snapshot,
        DecoderIdentity::new("enterprise24-r21-posting-pipeline-v1").expect("literal"),
        dispositions,
        posting_coverage,
    ) {
        Ok(value) => value,
        Err(_) => return rejected_result(diagnostics),
    };
    match LedgerAdapter::build(accounts, postings) {
        Ok(ledger) => Enterprise24AccountingPipelineResult {
            diagnostics,
            ledger: Some(ledger),
        },
        Err(_) => rejected_result(diagnostics),
    }
}

fn check_companion_disposition(
    record: &Enterprise24PartialRecord,
    carrier: MaterializedCheckVoidCompanionCarrier,
    evidence: &BTreeMap<u64, CheckVoidCompanionMasterEvidence>,
    decoder: &str,
) -> Result<PostingDisposition, ()> {
    let master_evidence = evidence
        .get(&u64::from(carrier.master_record_number()))
        .copied()
        .unwrap_or(CheckVoidCompanionMasterEvidence {
            canonical_zero_e4_row_count: 0,
            nonzero_posting_row_count: 0,
        });
    classify_materialized_check_void_companion(carrier, master_evidence).map_err(|_| ())?;
    let provenance = PostingProvenance::new(
        format!(
            "enterprise24:{}:{}:{}",
            Enterprise24AccountingTable::CheckLine.id(),
            record.raw_page_number,
            record.record_id
        ),
        u32::try_from(record.raw_page_number).ok(),
        Some(record.record_id),
        decoder,
    )
    .map_err(|_| ())?;
    Ok(PostingExclusion::new(provenance, PostingExclusionReason::SourceOrLinkRow).into())
}

/// Identifies the two exact non-posting Deposit headers found by the complete
/// table census.  A matching byte envelope alone is never enough: each header
/// must occur once in its complete same-transaction topology, and every
/// economic sibling must be independently adaptable and balanced.
fn deposit_nonposting_header_record_ids(
    rows: &[Enterprise24PartialRecord],
    schema: &RowSchema,
) -> Result<BTreeSet<(u64, u16)>, ()> {
    const HEADER_70_LEN: usize = 108;
    const HEADER_71_LEN: usize = 112;
    const HEADER_70_KIND: u8 = 0x70;
    const HEADER_71_KIND: u8 = 0x71;
    const LINKED_KIND: u8 = 0xe1;
    const COUNTERPART_F1_KIND: u8 = 0xf1;

    let mut by_transaction = BTreeMap::<u64, Vec<&Enterprise24PartialRecord>>::new();
    let mut all_targets = BTreeSet::new();
    for record in rows {
        if !all_targets.insert(deposit_partial_id(record, schema, "target_id")?) {
            return Err(());
        }
        by_transaction
            .entry(deposit_partial_id(record, schema, "transaction_id")?)
            .or_default()
            .push(record);
    }
    let mut headers = BTreeSet::new();
    for group in by_transaction.values() {
        let header_candidates = group
            .iter()
            .copied()
            .filter(|record| deposit_header_envelope(&record.bytes).is_some())
            .collect::<Vec<_>>();
        if header_candidates.is_empty() {
            continue;
        }
        if header_candidates.len() != 1 {
            return Err(());
        }
        let header = header_candidates[0];
        let Some(kind) = deposit_header_envelope(&header.bytes) else {
            return Err(());
        };
        let expected_split = match kind {
            HEADER_70_KIND => true,
            HEADER_71_KIND => false,
            _ => return Err(()),
        };
        if !deposit_header_fields_match(header, schema, expected_split)? {
            return Err(());
        }
        match kind {
            HEADER_70_KIND if header.bytes.len() == HEADER_70_LEN => {
                if group.len() != 4 {
                    return Err(());
                }
                let siblings = group
                    .iter()
                    .copied()
                    .filter(|record| !std::ptr::eq(*record, header))
                    .collect::<Vec<_>>();
                let mut adapted = Vec::new();
                for sibling in siblings {
                    let EnterprisePostingAdaptation::Posting(posting) =
                        adapt_enterprise_posting_row_partial(
                            Enterprise24AccountingTable::DepositLine,
                            schema,
                            &sibling.partial,
                        )
                        .map_err(|_| ())?
                    else {
                        return Err(());
                    };
                    adapted.push((sibling, posting));
                }
                let linked_sources = adapted
                    .iter()
                    .filter(|(record, posting)| {
                        record.bytes.get(3) == Some(&LINKED_KIND)
                            && posting.is_source == Some(true)
                            && posting.is_split == Some(true)
                    })
                    .count();
                let counterparts = adapted
                    .iter()
                    .filter(|(record, posting)| {
                        record.bytes.get(3) == Some(&COUNTERPART_F1_KIND)
                            && posting.is_source == Some(false)
                            && posting.is_split == Some(true)
                    })
                    .count();
                if linked_sources != 1
                    || counterparts != 2
                    || adapted
                        .iter()
                        .map(|(_, posting)| i128::from(posting.amount_cents))
                        .sum::<i128>()
                        != 0
                {
                    return Err(());
                }
            }
            HEADER_71_KIND if header.bytes.len() == HEADER_71_LEN => {
                if group.len() != 2 {
                    return Err(());
                }
                let sibling = group
                    .iter()
                    .copied()
                    .find(|record| !std::ptr::eq(*record, header))
                    .ok_or(())?;
                if sibling.bytes.get(3) != Some(&LINKED_KIND)
                    || !deposit_partial_bool(sibling, schema, "is_source_bool")?
                    || deposit_partial_bool(sibling, schema, "is_split_bool")?
                    || !deposit_partial_is_null(sibling, schema, "amount_amt")?
                    || deposit_partial_is_null(sibling, schema, "account_id")?
                    || !matches!(
                        adapt_enterprise_posting_row_partial(
                            Enterprise24AccountingTable::DepositLine,
                            schema,
                            &sibling.partial,
                        ),
                        Ok(EnterprisePostingAdaptation::Excluded(
                            EnterprisePostingExclusion::SourceOrLink { .. }
                        ))
                    )
                {
                    return Err(());
                }
            }
            _ => return Err(()),
        }
        headers.insert((header.raw_page_number, header.record_id));
    }
    Ok(headers)
}

fn deposit_header_envelope(bytes: &[u8]) -> Option<u8> {
    let [first, second, flags, kind, ..] = bytes else {
        return None;
    };
    let declared = usize::from(u16::from_le_bytes([*first, *second]));
    (declared == bytes.len() && *flags == 0 && matches!(*kind, 0x70 | 0x71)).then_some(*kind)
}

fn deposit_header_fields_match(
    record: &Enterprise24PartialRecord,
    schema: &RowSchema,
    expected_split: bool,
) -> Result<bool, ()> {
    Ok(deposit_partial_is_null(record, schema, "account_id")?
        && deposit_partial_is_null(record, schema, "amount_amt")?
        && !deposit_partial_bool(record, schema, "is_source_bool")?
        && !deposit_partial_bool(record, schema, "is_no_post_bool")?
        && !deposit_partial_bool(record, schema, "is_memorized_transaction_bool")?
        && deposit_partial_bool(record, schema, "is_split_bool")? == expected_split)
}

fn deposit_partial_value<'a>(
    record: &'a Enterprise24PartialRecord,
    schema: &'a RowSchema,
    name: &str,
) -> Result<&'a Value, ()> {
    prefix_value_by_column_name(schema, &record.partial, name)
        .map_err(|_| ())?
        .ok_or(())
}

fn deposit_partial_id(
    record: &Enterprise24PartialRecord,
    schema: &RowSchema,
    name: &str,
) -> Result<u64, ()> {
    let column = schema
        .columns
        .iter()
        .find(|column| column.name == name)
        .ok_or(())?;
    if !matches!(
        column.column_type,
        ColumnType::Integer
            | ColumnType::Integer2
            | ColumnType::UInt32
            | ColumnType::UInt64
            | ColumnType::Int64
    ) {
        return Err(());
    }
    match deposit_partial_value(record, schema, name)? {
        Value::Unsigned(value) if *value != 0 => Ok(*value),
        Value::Integer(value) if *value > 0 => u64::try_from(*value).map_err(|_| ()),
        _ => Err(()),
    }
}

fn deposit_partial_bool(
    record: &Enterprise24PartialRecord,
    schema: &RowSchema,
    name: &str,
) -> Result<bool, ()> {
    match boolean_value_by_column_name(schema, &record.partial, name)
        .map_err(|_| ())?
        .ok_or(())?
    {
        Value::Boolean(value) => Ok(*value),
        _ => Err(()),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DepositTableValidationError {
    Adaptation,
    Unbalanced,
}

fn validate_deposit_master_balances(
    rows: &[Enterprise24PartialRecord],
    schema: &RowSchema,
    headers: &BTreeSet<(u64, u16)>,
) -> Result<(), DepositTableValidationError> {
    let mut balances = BTreeMap::<u64, i128>::new();
    for record in rows {
        if headers.contains(&(record.raw_page_number, record.record_id)) {
            continue;
        }
        let adaptation = adapt_enterprise_posting_row_partial(
            Enterprise24AccountingTable::DepositLine,
            schema,
            &record.partial,
        )
        .map_err(|_| DepositTableValidationError::Adaptation)?;
        if let EnterprisePostingAdaptation::Posting(posting) = adaptation {
            *balances.entry(posting.transaction_id).or_default() +=
                i128::from(posting.amount_cents);
        }
    }
    balances
        .into_values()
        .all(|balance| balance == 0)
        .then_some(())
        .ok_or(DepositTableValidationError::Unbalanced)
}

fn deposit_partial_is_null(
    record: &Enterprise24PartialRecord,
    schema: &RowSchema,
    name: &str,
) -> Result<bool, ()> {
    Ok(matches!(
        deposit_partial_value(record, schema, name)?,
        Value::Null
    ))
}

fn deposit_nonposting_header_disposition(
    record: &Enterprise24PartialRecord,
    decoder: &str,
) -> Result<PostingDisposition, ()> {
    let provenance = PostingProvenance::new(
        format!(
            "enterprise24:{}:{}:{}",
            Enterprise24AccountingTable::DepositLine.id(),
            record.raw_page_number,
            record.record_id
        ),
        u32::try_from(record.raw_page_number).ok(),
        Some(record.record_id),
        decoder,
    )
    .map_err(|_| ())?;
    Ok(PostingExclusion::new(provenance, PostingExclusionReason::SourceOrLinkRow).into())
}

fn try_materialized_check_dispositions(
    rows: &Enterprise24PartialTableRows,
    schema: &RowSchema,
    identity_map: &BTreeMap<u32, AccountId>,
    links: &crate::check_split_links::CheckSplitLinks,
) -> Result<Vec<PostingDisposition>, ()> {
    prepare_check_dispositions(rows, schema, identity_map, links, |record| {
        adapt_check_observation(record, schema)
    })
}

/// Every nonzero amount remains on the strict physical path. A direct
/// canonical zero with an opaque suffix may instead be a neutral observation
/// only when the attested named prefix and the fixed physical header agree.
/// This does not attest the suffix or permit a schema-derived nonzero amount.
fn adapt_check_observation(
    record: &Enterprise24PartialRecord,
    schema: &RowSchema,
) -> Result<EnterprisePostingAdaptation, ()> {
    match MaterializedCheckPostingRow::parse(&record.bytes) {
        Ok(row) => adapt_materialized_check_posting_row(&row).map_err(|_| ()),
        Err(crate::MaterializedCheckPostingRowError::UnattestedAmountEnvelope { .. }) => {
            let adaptation = adapt_enterprise_posting_row_partial(
                Enterprise24AccountingTable::CheckLine,
                schema,
                &record.partial,
            )
            .map_err(|_| ())?;
            let EnterprisePostingAdaptation::Excluded(
                EnterprisePostingExclusion::CanonicalZeroAmount {
                    target_id,
                    transaction_id,
                    account_id,
                    transaction_date,
                    transaction_type,
                },
            ) = adaptation
            else {
                return Err(());
            };
            let bytes = &record.bytes;
            if bytes.len() < 0x55
                || usize::from(u16::from_le_bytes([bytes[0], bytes[1]])) != bytes.len()
                || bytes[2] != 0
                || bytes[3] != crate::MATERIALIZED_CHECK_POSTING_KIND
                || bytes.get(0x53..0x55) != Some(&[0, 0x81])
            {
                return Err(());
            }
            let read = |offset: usize| {
                bytes
                    .get(offset..offset + 4)
                    .and_then(|value| value.try_into().ok())
                    .map(u32::from_le_bytes)
            };
            if read(0x0c) != u32::try_from(target_id).ok()
                || read(0x10) != u32::try_from(transaction_id).ok()
                || read(0x14) != u32::try_from(account_id).ok()
                || crate::MaterializedPostingDate::from_raw_bits(read(0x18).ok_or(())?)
                    .map_err(|_| ())?
                    .accounting_date()
                    != transaction_date
                || transaction_type != crate::EnterprisePostingTransactionType::Check
                || (read(0x22).ok_or(())? == 0 && read(0x1e).ok_or(())? == 0)
            {
                return Err(());
            }
            Ok(EnterprisePostingAdaptation::Excluded(
                EnterprisePostingExclusion::CanonicalZeroAmount {
                    target_id,
                    transaction_id,
                    account_id,
                    transaction_date,
                    transaction_type,
                },
            ))
        }
        Err(_) => Err(()),
    }
}

fn try_partial_check_dispositions(
    rows: &Enterprise24PartialTableRows,
    schema: &RowSchema,
    identity_map: &BTreeMap<u32, AccountId>,
    links: &crate::check_split_links::CheckSplitLinks,
) -> Result<Vec<PostingDisposition>, ()> {
    prepare_check_dispositions(rows, schema, identity_map, links, |record| {
        adapt_enterprise_posting_row_partial(
            Enterprise24AccountingTable::CheckLine,
            schema,
            &record.partial,
        )
        .map_err(|_| ())
    })
}

#[derive(Clone, Copy)]
struct CompactCheckSourceLink {
    target_id: u64,
    transaction_id: u64,
    transaction_date: crate::AccountingDate,
    next_target_id: u64,
    sibling_account_id: u64,
}

/// The compact kind-64 source row is an observed, schema-bound link carrier.
/// Its nullable principal fields cannot be interpreted as a posting.  Admission
/// is deferred until its link reaches a retained posting in the same balanced
/// Check, either directly or through a split chain proven from the header and lines.
fn compact_check_source_link(
    record: &Enterprise24PartialRecord,
    schema: &RowSchema,
) -> Result<Option<CompactCheckSourceLink>, ()> {
    let bytes = &record.bytes;
    if bytes.len() != 151
        || usize::from(u16::from_le_bytes([bytes[0], bytes[1]])) != bytes.len()
        || bytes[2] != 0
        || bytes[3] != crate::MATERIALIZED_CHECK_VOID_COMPANION_KIND
    {
        return Ok(None);
    }
    let target_id = check_partial_id(record, schema, "target_id")?;
    let transaction_id = check_partial_id(record, schema, "transaction_id")?;
    let next_target_id = check_partial_id(record, schema, "next_target_id")?;
    let sibling_account_id = check_partial_id(record, schema, "sibling_account_id")?;
    let transaction_date = check_partial_date(record, schema, "transaction_date")?;
    if bytes
        .get(0x0c..0x10)
        .and_then(|value| value.try_into().ok())
        .map(u32::from_le_bytes)
        != u32::try_from(target_id).ok()
        || bytes
            .get(0x10..0x14)
            .and_then(|value| value.try_into().ok())
            .map(u32::from_le_bytes)
            != u32::try_from(transaction_id).ok()
        || !check_partial_is_null(record, schema, "account_id")?
        || !check_partial_is_null(record, schema, "amount_amt")?
        || check_partial_small_int(record, schema, "transaction_view_type")? != 3
        || check_partial_bool(record, schema, "is_source_bool")?
        || check_partial_bool(record, schema, "is_no_post_bool")?
        || check_partial_bool(record, schema, "is_memorized_transaction_bool")?
        || !check_partial_bool(record, schema, "is_split_bool")?
        || target_id == transaction_id
        || target_id == next_target_id
    {
        return Err(());
    }
    Ok(Some(CompactCheckSourceLink {
        target_id,
        transaction_id,
        transaction_date,
        next_target_id,
        sibling_account_id,
    }))
}

fn check_partial_value<'a>(
    record: &'a Enterprise24PartialRecord,
    schema: &'a RowSchema,
    name: &str,
) -> Result<(&'a opensqlany::ColumnDef, &'a Value), ()> {
    let columns = schema
        .columns
        .iter()
        .filter(|column| column.name == name)
        .collect::<Vec<_>>();
    let [column] = columns.as_slice() else {
        return Err(());
    };
    let value = if column.column_type == ColumnType::Boolean {
        boolean_value_by_column_name(schema, &record.partial, name).map_err(|_| ())?
    } else {
        prefix_value_by_column_name(schema, &record.partial, name).map_err(|_| ())?
    }
    .ok_or(())?;
    Ok((column, value))
}

fn check_partial_id(
    record: &Enterprise24PartialRecord,
    schema: &RowSchema,
    name: &str,
) -> Result<u64, ()> {
    let (column, value) = check_partial_value(record, schema, name)?;
    if !matches!(
        column.column_type,
        ColumnType::Integer
            | ColumnType::Integer2
            | ColumnType::UInt32
            | ColumnType::UInt64
            | ColumnType::Int64
    ) {
        return Err(());
    }
    match value {
        Value::Integer(value) if *value > 0 => u64::try_from(*value).map_err(|_| ()),
        Value::Unsigned(value) if *value != 0 => Ok(*value),
        _ => Err(()),
    }
}

fn check_partial_date(
    record: &Enterprise24PartialRecord,
    schema: &RowSchema,
    name: &str,
) -> Result<crate::AccountingDate, ()> {
    let (column, value) = check_partial_value(record, schema, name)?;
    let Value::Date(value) = value else {
        return Err(());
    };
    (column.column_type == ColumnType::Date)
        .then(|| crate::MaterializedPostingDate::from_raw_minutes(value.raw_minutes))
        .ok_or(())?
        .map_err(|_| ())
        .map(|value| value.accounting_date())
}

fn check_partial_small_int(
    record: &Enterprise24PartialRecord,
    schema: &RowSchema,
    name: &str,
) -> Result<i64, ()> {
    let (column, value) = check_partial_value(record, schema, name)?;
    if column.column_type != ColumnType::SmallInt {
        return Err(());
    }
    match value {
        Value::Integer(value) => Ok(*value),
        Value::Unsigned(value) => i64::try_from(*value).map_err(|_| ()),
        _ => Err(()),
    }
}

fn check_partial_bool(
    record: &Enterprise24PartialRecord,
    schema: &RowSchema,
    name: &str,
) -> Result<bool, ()> {
    let (column, value) = check_partial_value(record, schema, name)?;
    matches!(column.column_type, ColumnType::Boolean)
        .then_some(())
        .ok_or(())?;
    match value {
        Value::Boolean(value) => Ok(*value),
        _ => Err(()),
    }
}

fn check_partial_is_null(
    record: &Enterprise24PartialRecord,
    schema: &RowSchema,
    name: &str,
) -> Result<bool, ()> {
    Ok(matches!(
        check_partial_value(record, schema, name)?.1,
        Value::Null
    ))
}

fn check_adaptation_target(adaptation: &EnterprisePostingAdaptation) -> Result<u64, ()> {
    match adaptation {
        EnterprisePostingAdaptation::Posting(row) => Ok(row.target_id),
        EnterprisePostingAdaptation::Excluded(
            EnterprisePostingExclusion::CanonicalZeroAmount { target_id, .. }
            | EnterprisePostingExclusion::NoPost { target_id, .. }
            | EnterprisePostingExclusion::MemorizedTransaction { target_id, .. }
            | EnterprisePostingExclusion::SourceOrLink { target_id, .. },
        ) => Ok(*target_id),
        EnterprisePostingAdaptation::Excluded(
            EnterprisePostingExclusion::CanonicalZeroVoided { .. },
        ) => Err(()),
    }
}

#[derive(Default)]
struct CheckMasterObservation {
    zero_targets: BTreeSet<u64>,
    nonzero_count: u64,
    nonzero_net: i128,
}

/// Both strategies use the same complete-family validation. Observations are
/// collected once, so balance, companion proof, and normalization cannot
/// accidentally use different decoders or skip a zero-only observation.
fn prepare_check_dispositions(
    rows: &Enterprise24PartialTableRows,
    schema: &RowSchema,
    identity_map: &BTreeMap<u32, AccountId>,
    links: &crate::check_split_links::CheckSplitLinks,
    adapt: impl Fn(&Enterprise24PartialRecord) -> Result<EnterprisePostingAdaptation, ()>,
) -> Result<Vec<PostingDisposition>, ()> {
    let mut observations = Vec::with_capacity(rows.records.len());
    let mut compact_sources = BTreeMap::new();
    let mut carriers = BTreeMap::<usize, MaterializedCheckVoidCompanionCarrier>::new();
    let mut carrier_counts = BTreeMap::<u64, usize>::new();
    let mut carrier_targets = BTreeSet::new();
    let mut all_targets = BTreeSet::new();
    let mut masters = BTreeMap::<u64, CheckMasterObservation>::new();
    for (index, record) in rows.records.iter().enumerate() {
        if let Ok(carrier) = MaterializedCheckVoidCompanionCarrier::parse(&record.bytes) {
            let master = u64::from(carrier.master_record_number());
            let target = u64::from(carrier.target_record_number());
            if target == master || !carrier_targets.insert(target) || !all_targets.insert(target) {
                return Err(());
            }
            *carrier_counts.entry(master).or_default() += 1;
            carriers.insert(index, carrier);
            observations.push(None);
            continue;
        }
        if record.bytes.len() == 151
            && record.bytes.get(3) == Some(&crate::MATERIALIZED_CHECK_VOID_COMPANION_KIND)
        {
            let source = compact_check_source_link(record, schema)?.ok_or(())?;
            if !all_targets.insert(source.target_id) {
                return Err(());
            }
            compact_sources.insert(index, source);
            observations.push(None);
            continue;
        }
        let adaptation = adapt(record)?;
        let target = check_adaptation_target(&adaptation)?;
        if !all_targets.insert(target) {
            return Err(());
        }
        observations.push(Some(adaptation));
    }

    let retained = observations
        .iter()
        .flatten()
        .filter_map(|adaptation| match adaptation {
            EnterprisePostingAdaptation::Posting(row) => Some((row.target_id, row.clone())),
            _ => None,
        })
        .collect::<BTreeMap<_, _>>();
    let mut compact_next_targets = BTreeSet::new();
    let compact_targets: BTreeSet<_> = compact_sources
        .values()
        .map(|link| link.target_id)
        .collect();
    for (index, source) in compact_sources {
        let next = if let Some(direct) = retained.get(&source.next_target_id) {
            direct
        } else {
            if !compact_targets.contains(&source.next_target_id) {
                return Err(());
            }
            let (bank, detail) = links
                .verified_endpoints(
                    source.transaction_id,
                    source.transaction_date,
                    source.target_id,
                    source.next_target_id,
                    source.sibling_account_id,
                )
                .ok_or(())?;
            let verified = |endpoint: crate::check_split_links::VerifiedCheckPosting| {
                retained.get(&endpoint.target).filter(|row| {
                    row.transaction_id == source.transaction_id
                        && row.transaction_date == source.transaction_date
                        && row.account_id == endpoint.account
                        && row.amount_cents == endpoint.cents
                })
            };
            verified(bank).ok_or(())?;
            verified(detail).ok_or(())?
        };
        if next.transaction_id != source.transaction_id
            || next.transaction_date != source.transaction_date
            || next.account_id == source.sibling_account_id
            || !identity_map.contains_key(&u32::try_from(next.account_id).map_err(|_| ())?)
            || !identity_map
                .contains_key(&u32::try_from(source.sibling_account_id).map_err(|_| ())?)
            || !compact_next_targets.insert(source.next_target_id)
        {
            return Err(());
        }
        let mut sibling_present = false;
        for adaptation in observations.iter().flatten() {
            let (master, date, account) = match adaptation {
                EnterprisePostingAdaptation::Posting(row) => (
                    row.transaction_id,
                    row.transaction_date,
                    Some(row.account_id),
                ),
                EnterprisePostingAdaptation::Excluded(
                    EnterprisePostingExclusion::CanonicalZeroAmount {
                        transaction_id,
                        transaction_date,
                        account_id,
                        ..
                    },
                ) => (*transaction_id, *transaction_date, Some(*account_id)),
                _ => continue,
            };
            if master == source.transaction_id {
                if date != source.transaction_date {
                    return Err(());
                }
                sibling_present |= account == Some(source.sibling_account_id);
            }
        }
        if !sibling_present {
            return Err(());
        }
        observations[index] = Some(EnterprisePostingAdaptation::Excluded(
            EnterprisePostingExclusion::SourceOrLink {
                target_id: source.target_id,
                transaction_id: source.transaction_id,
            },
        ));
    }

    let mut targets = BTreeSet::new();
    for adaptation in observations.iter().flatten() {
        let monetary = match &adaptation {
            EnterprisePostingAdaptation::Posting(row) => {
                let master = masters.entry(row.transaction_id).or_default();
                master.nonzero_count += 1;
                master.nonzero_net += i128::from(row.amount_cents);
                Some(row.target_id)
            }
            EnterprisePostingAdaptation::Excluded(
                EnterprisePostingExclusion::CanonicalZeroAmount {
                    target_id,
                    transaction_id,
                    ..
                },
            ) => {
                masters
                    .entry(*transaction_id)
                    .or_default()
                    .zero_targets
                    .insert(*target_id);
                Some(*target_id)
            }
            EnterprisePostingAdaptation::Excluded(
                EnterprisePostingExclusion::NoPost { .. }
                | EnterprisePostingExclusion::MemorizedTransaction { .. }
                | EnterprisePostingExclusion::SourceOrLink { .. },
            ) => None,
            // No current adapter produces this legacy lifecycle assertion.
            // It cannot substitute for the complete companion proof below.
            EnterprisePostingAdaptation::Excluded(
                EnterprisePostingExclusion::CanonicalZeroVoided { .. },
            ) => return Err(()),
        };
        if monetary.is_some_and(|target| !targets.insert(target)) {
            return Err(());
        }
    }
    let target_collision = !targets.is_disjoint(&carrier_targets);
    let carrier_count_invalid = carrier_counts.values().any(|count| *count != 1);
    let master_invalid = masters.values().any(|master| master.nonzero_net != 0);
    if target_collision || carrier_count_invalid || master_invalid {
        return Err(());
    }
    let mut evidence = BTreeMap::new();
    for master in carrier_counts.keys() {
        let observation = masters.get(master).ok_or(())?;
        if observation.zero_targets.len() != 2 || observation.nonzero_count != 0 {
            return Err(());
        }
        evidence.insert(
            *master,
            CheckVoidCompanionMasterEvidence {
                canonical_zero_e4_row_count: 2,
                nonzero_posting_row_count: 0,
            },
        );
    }
    rows.records
        .iter()
        .zip(observations)
        .enumerate()
        .map(|(index, (record, adaptation))| {
            if let Some(carrier) = carriers.get(&index) {
                check_companion_disposition(record, *carrier, &evidence, rows.policy.version)
            } else {
                normalized_disposition(
                    Enterprise24AccountingTable::CheckLine,
                    record,
                    adaptation.ok_or(())?,
                    identity_map,
                    rows.policy.version,
                )
                .map_err(|_| ())
            }
        })
        .collect()
}

#[cfg(test)]
fn validate_check_master_balances(rows: &[Enterprise24PartialRecord]) -> Result<(), ()> {
    let accounts = BTreeMap::from([
        (7, AccountId::new("sample-account-a").unwrap()),
        (8, AccountId::new("sample-account-b").unwrap()),
    ]);
    let table = Enterprise24PartialTableRows {
        policy: enterprise24_r21_partial_table_policy(Enterprise24AccountingTable::CheckLine)
            .ok_or(())?,
        records: rows.to_vec(),
        coverage: Enterprise24PartialTableCoverage::default(),
    };
    prepare_check_dispositions(
        &table,
        &RowSchema::new(Vec::new()),
        &accounts,
        &Default::default(),
        |record| {
            let row = MaterializedCheckPostingRow::parse(&record.bytes).map_err(|_| ())?;
            adapt_materialized_check_posting_row(&row).map_err(|_| ())
        },
    )
    .map(|_| ())
}

/// Lifecycle flags must be present and agree across every retained line of
/// a Bill master. Monetary/date/view parsing and balance validation still run
/// before a no-post or memorized exclusion can reach the final ledger.
fn bill_lifecycle_states(
    records: &[Enterprise24PartialRecord],
    schema: Option<&RowSchema>,
) -> Result<BTreeMap<u32, (bool, bool)>, ()> {
    let mut states = BTreeMap::new();
    if records.is_empty() {
        return Ok(states);
    }
    let schema = schema.ok_or(())?;
    for record in records {
        let row = MaterializedBillPostingRow::parse(&record.bytes).map_err(|_| ())?;
        let state = (
            named_bool(schema, &record.partial, "is_no_post_bool").ok_or(())?,
            named_bool(schema, &record.partial, "is_memorized_transaction_bool").ok_or(())?,
        );
        if states
            .insert(row.master_record_number(), state)
            .is_some_and(|prior| prior != state)
        {
            return Err(());
        }
    }
    Ok(states)
}

fn validate_materialized_bill_zero_families(rows: &[Enterprise24PartialRecord]) -> Result<(), ()> {
    let mut families = BTreeMap::<u32, Vec<MaterializedBillPostingRow>>::new();
    let mut targets = BTreeSet::new();
    for record in rows {
        let row = MaterializedBillPostingRow::parse(&record.bytes).map_err(|_| ())?;
        if !targets.insert(row.target_record_number()) {
            return Err(());
        }
        families
            .entry(row.master_record_number())
            .or_default()
            .push(row);
    }
    for family in families.values() {
        let zeros = family
            .iter()
            .filter(|row| row.has_canonical_zero_amount())
            .collect::<Vec<_>>();
        if zeros.is_empty() {
            continue;
        }
        // Canonical-zero splits can coexist with balanced monetary siblings.
        // Logical targets identify distinct lines, even when accounts repeat.
        // A uniform date and known view preserve the attested Bill family;
        // zero does not select a current version or establish a void.
        let zero = zeros[0];
        let date = zero.posting_date().map_err(|_| ())?;
        let kind = zero.transaction_kind().ok_or(())?;
        let mut net = 0_i128;
        for row in family {
            if row.posting_date().map_err(|_| ())? != date || row.transaction_kind() != Some(kind) {
                return Err(());
            }
            if !row.has_canonical_zero_amount() {
                net += i128::from(row.signed_cents());
            }
        }
        if net != 0 {
            return Err(());
        }
    }
    Ok(())
}

/// Generic families that now expose an attested canonical-zero adaptation use
/// the same no-mixed-siblings rule as Check. This includes Deposit so the new
/// adapter branch cannot silently widen that family.
fn validate_partial_zero_families(
    table: Enterprise24AccountingTable,
    rows: &[Enterprise24PartialRecord],
    schema: &RowSchema,
    proven_headers: &BTreeSet<(u64, u16)>,
) -> Result<(), ()> {
    if table == Enterprise24AccountingTable::DepositLine {
        return validate_deposit_zero_families(rows, schema, proven_headers);
    }
    let mut families = BTreeMap::<u64, (u32, u32)>::new();
    let mut targets = BTreeSet::new();
    for record in rows {
        if proven_headers.contains(&(record.raw_page_number, record.record_id)) {
            continue;
        }
        let adaptation =
            adapt_enterprise_posting_row_partial(table, schema, &record.partial).map_err(|_| ())?;
        let (target_id, transaction_id, zero) = match adaptation {
            EnterprisePostingAdaptation::Posting(row) => (row.target_id, row.transaction_id, false),
            EnterprisePostingAdaptation::Excluded(
                EnterprisePostingExclusion::CanonicalZeroAmount {
                    target_id,
                    transaction_id,
                    ..
                },
            )
            | EnterprisePostingAdaptation::Excluded(
                EnterprisePostingExclusion::CanonicalZeroVoided {
                    target_id,
                    transaction_id,
                    ..
                },
            ) => (target_id, transaction_id, true),
            EnterprisePostingAdaptation::Excluded(_) => continue,
        };
        if !targets.insert(target_id) {
            return Err(());
        }
        let entry = families.entry(transaction_id).or_default();
        if zero {
            entry.0 += 1;
        } else {
            entry.1 += 1;
        }
    }
    families
        .into_values()
        .all(|(zeros, nonzeros)| zeros == 0 || nonzeros == 0)
        .then_some(())
        .ok_or(())
}

fn validate_deposit_zero_families(
    rows: &[Enterprise24PartialRecord],
    schema: &RowSchema,
    proven_headers: &BTreeSet<(u64, u16)>,
) -> Result<(), ()> {
    let mut families = BTreeMap::<u64, Vec<(crate::AccountingDate, i64, bool)>>::new();
    let mut targets = BTreeSet::new();
    for record in rows {
        if proven_headers.contains(&(record.raw_page_number, record.record_id)) {
            continue;
        }
        let adaptation = adapt_enterprise_posting_row_partial(
            Enterprise24AccountingTable::DepositLine,
            schema,
            &record.partial,
        )
        .map_err(|_| ())?;
        let (target, master, date, amount, zero) = match adaptation {
            EnterprisePostingAdaptation::Posting(row) => (
                row.target_id,
                row.transaction_id,
                row.transaction_date,
                row.amount_cents,
                false,
            ),
            EnterprisePostingAdaptation::Excluded(
                EnterprisePostingExclusion::CanonicalZeroAmount {
                    target_id,
                    transaction_id,
                    transaction_date,
                    ..
                },
            ) => (target_id, transaction_id, transaction_date, 0, true),
            EnterprisePostingAdaptation::Excluded(
                EnterprisePostingExclusion::CanonicalZeroVoided { .. },
            ) => return Err(()),
            EnterprisePostingAdaptation::Excluded(_) => continue,
        };
        if !targets.insert(target) {
            return Err(());
        }
        families
            .entry(master)
            .or_default()
            .push((date, amount, zero));
    }
    for family in families.values() {
        if family.iter().any(|(_, _, zero)| *zero) {
            // Zero is a neutral monetary line, not evidence that a deposit is
            // void. Keep all nonzero siblings and require the complete family
            // to balance on one date. Account joins still occur downstream.
            if family.iter().any(|(date, _, _)| *date != family[0].0)
                || family
                    .iter()
                    .map(|(_, amount, _)| i128::from(*amount))
                    .sum::<i128>()
                    != 0
            {
                return Err(());
            }
        }
    }
    Ok(())
}

fn add_table_coverage(
    diagnostics: &mut Enterprise24AccountingCoverageDiagnostics,
    policy_table_id: u32,
    coverage: &Enterprise24PartialTableCoverage,
) {
    if policy_table_id != coverage.table_id {
        diagnostics.blockers.push(
            Enterprise24AccountingPipelineBlocker::TablePolicyCoverageMismatch {
                policy_table_id,
                coverage_table_id: coverage.table_id,
            },
        );
        return;
    }
    if diagnostics.tables.contains_key(&coverage.table_id) {
        diagnostics.blockers.push(
            Enterprise24AccountingPipelineBlocker::DuplicateTableCoverage {
                table_id: coverage.table_id,
            },
        );
        return;
    }
    diagnostics
        .tables
        .insert(coverage.table_id, coverage.clone());
}

fn rejected_result(
    mut diagnostics: Enterprise24AccountingCoverageDiagnostics,
) -> Enterprise24AccountingPipelineResult {
    diagnostics
        .blockers
        .push(Enterprise24AccountingPipelineBlocker::LedgerContractRejected);
    diagnostics.blockers.sort();
    diagnostics.blockers.dedup();
    Enterprise24AccountingPipelineResult {
        diagnostics,
        ledger: None,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NormalizationFailure {
    MissingAccountIdentity,
    Other,
}

fn normalized_general_journal_disposition(
    carrier: &MaterializedGeneralJournalDisposition,
    record: &Enterprise24PartialRecord,
    identity_map: &BTreeMap<u32, AccountId>,
    decoder: &str,
    metadata: &PostingMetadata,
    diagnostics: &mut Enterprise24AccountingCoverageDiagnostics,
) -> Result<PostingDisposition, NormalizationFailure> {
    let table = Enterprise24AccountingTable::GeneralJournalLine;
    let adaptation = match carrier {
        MaterializedGeneralJournalDisposition::Posting(row) => {
            adapt_materialized_general_journal_posting_row(row)
                .map_err(|_| NormalizationFailure::Other)?
        }
        MaterializedGeneralJournalDisposition::CanonicalZeroAmount(row)
            if row.belongs_to_posting_transaction() =>
        {
            let date = crate::MaterializedPostingDate::from_raw_bits(row.date_raw())
                .map_err(|_| NormalizationFailure::Other)?;
            EnterprisePostingAdaptation::Excluded(EnterprisePostingExclusion::CanonicalZeroAmount {
                target_id: u64::from(row.target_record_number()),
                transaction_id: u64::from(row.master_record_number()),
                account_id: u64::from(row.account_record_number()),
                transaction_date: date.accounting_date(),
                transaction_type: crate::EnterprisePostingTransactionType::GeneralJournal,
            })
        }
        MaterializedGeneralJournalDisposition::CanonicalZeroAmount(_) => {
            return Ok(PostingExclusion::new(
                posting_provenance(table, record, decoder)?,
                PostingExclusionReason::CanonicalZeroAmount,
            )
            .into());
        }
        MaterializedGeneralJournalDisposition::SourceOrLink(_)
        | MaterializedGeneralJournalDisposition::AuxiliaryLinkChain { .. }
        | MaterializedGeneralJournalDisposition::TerminalMetadataCarrier { .. }
        | MaterializedGeneralJournalDisposition::HeaderMetadataCarrier { .. } => {
            return Ok(PostingExclusion::new(
                posting_provenance(table, record, decoder)?,
                PostingExclusionReason::SourceOrLinkRow,
            )
            .into());
        }
    };
    let mut result = normalized_disposition(table, record, adaptation, identity_map, decoder)?;
    enrich_journal_disposition(&mut result, &record.bytes, metadata, diagnostics);
    Ok(result)
}

fn enrich_journal_disposition(
    disposition: &mut PostingDisposition,
    record: &[u8],
    metadata: &PostingMetadata,
    diagnostics: &mut Enterprise24AccountingCoverageDiagnostics,
) {
    let (name, document_number, memo) = match disposition {
        PostingDisposition::Posting(row) => {
            (&mut row.name, &mut row.document_number, &mut row.memo)
        }
        PostingDisposition::Excluded(exclusion) => {
            let Some(row) = exclusion.zero_activity_mut() else {
                return;
            };
            (&mut row.name, &mut row.document_number, &mut row.memo)
        }
    };
    let Some(details) =
        crate::materialized_general_journal_posting::decode_general_journal_line_details(record)
    else {
        diagnostics.journal_details_unavailable += 1;
        return;
    };
    if details.name_unavailable {
        diagnostics.journal_names_unresolved += 1;
    } else if let Some((kind, id)) = details.name_reference {
        match metadata.names.resolve(kind, id) {
            Some(display_name) => *name = Some(display_name.to_owned()),
            None => diagnostics.journal_names_unresolved += 1,
        }
    }
    let master = details.master_record_number;
    let date = details.date_raw;
    let number = journal_text_with_fallback(
        details.document_number,
        details.document_number_unavailable,
        || metadata.headers.document_number(master, date),
    );
    let description = journal_text_with_fallback(details.memo, details.memo_unavailable, || {
        metadata.headers.memo(master, date)
    });
    diagnostics.journal_details_unavailable += u64::from(number.is_none() || description.is_none());
    *document_number = number.flatten();
    *memo = description.flatten();
}

// Only a physically absent line field inherits the posted header's value.
// An explicit empty string stays empty; unreadable data stays unconfirmed.
fn journal_text_with_fallback<'a>(
    line: Option<String>,
    unreadable: bool,
    header: impl FnOnce() -> Option<Option<&'a str>>,
) -> Option<Option<String>> {
    if unreadable {
        return None;
    }
    match line {
        Some(text) => Some(Some(text)),
        None => header().map(|field| field.map(str::to_owned)),
    }
}

fn posting_provenance(
    table: Enterprise24AccountingTable,
    record: &Enterprise24PartialRecord,
    decoder: &str,
) -> Result<PostingProvenance, NormalizationFailure> {
    PostingProvenance::new(
        format!(
            "enterprise24:{}:{}:{}",
            table.id(),
            record.raw_page_number,
            record.record_id
        ),
        u32::try_from(record.raw_page_number).ok(),
        Some(record.record_id),
        decoder,
    )
    .map_err(|_| NormalizationFailure::Other)
}

/// Attach descriptive fields only after the accounting and lifecycle decisions succeed.
fn normalized_bill_disposition(
    table: Enterprise24AccountingTable,
    record: &Enterprise24PartialRecord,
    adaptation: EnterprisePostingAdaptation,
    identity_map: &BTreeMap<u32, AccountId>,
    decoder: &str,
    metadata: &PostingMetadata,
    diagnostics: &mut Enterprise24AccountingCoverageDiagnostics,
) -> Result<PostingDisposition, NormalizationFailure> {
    if !matches!(
        table,
        Enterprise24AccountingTable::BillLine | Enterprise24AccountingTable::BillPaymentCheckLine
    ) {
        return normalized_disposition(table, record, adaptation, identity_map, decoder);
    }
    let key = match &adaptation {
        EnterprisePostingAdaptation::Posting(row) => Some((
            row.transaction_type,
            row.transaction_id,
            row.transaction_date,
        )),
        EnterprisePostingAdaptation::Excluded(
            EnterprisePostingExclusion::CanonicalZeroAmount {
                transaction_type,
                transaction_id,
                transaction_date,
                ..
            },
        ) => Some((*transaction_type, *transaction_id, *transaction_date)),
        _ => None,
    };
    let mut disposition = normalized_disposition(table, record, adaptation, identity_map, decoder)?;
    let Some((kind, master, date)) = key else {
        return Ok(disposition);
    };
    let (name, number, memo) = match &mut disposition {
        PostingDisposition::Posting(p) => (&mut p.name, &mut p.document_number, &mut p.memo),
        PostingDisposition::Excluded(e) => {
            let Some(z) = e.zero_activity_mut() else {
                return Ok(disposition);
            };
            (&mut z.name, &mut z.document_number, &mut z.memo)
        }
    };
    let header = u32::try_from(master)
        .ok()
        .and_then(|master| metadata.bill_headers.lookup(kind, master, date));
    let resolved_name = header.and_then(|h| match h.vendor_id {
        Some(id) => metadata
            .names
            .resolve(crate::JournalNameKind::Vendor, id)
            .map(Some),
        None => Some(None),
    });
    let document = header.and_then(|h| h.document_number());
    let description = if table == Enterprise24AccountingTable::BillPaymentCheckLine {
        header.and_then(|h| h.memo())
    } else {
        match metadata
            .bill_lines
            .memo(record.raw_page_number, record.record_id)
        {
            // A verified absent line memo inherits the same posted bill's memo.
            // Explicit empty text and an unverified line each retain their own meaning.
            Some(None) => header.and_then(|h| h.memo()),
            line => line,
        }
    };
    diagnostics.bill_names_unresolved += u64::from(resolved_name.is_none());
    diagnostics.bill_details_unavailable += u64::from(document.is_none() || description.is_none());
    *name = resolved_name.flatten().map(str::to_owned);
    *number = document.flatten().map(str::to_owned);
    *memo = description.flatten().map(str::to_owned);
    Ok(disposition)
}

/// Apply report fields to the selected line after the table's lifecycle checks.
/// A structural exclusion or void companion has no report row to enrich.
fn enrich_bank_disposition(
    table: Enterprise24AccountingTable,
    record: &Enterprise24PartialRecord,
    disposition: &mut PostingDisposition,
    metadata: &PostingMetadata,
    diagnostics: &mut Enterprise24AccountingCoverageDiagnostics,
) {
    let (master, date, name, number, memo) = match disposition {
        PostingDisposition::Posting(p) => (
            &p.transaction_id,
            p.date,
            &mut p.name,
            &mut p.document_number,
            &mut p.memo,
        ),
        PostingDisposition::Excluded(e) => {
            let Some(z) = e.zero_activity_mut() else {
                return;
            };
            (
                &z.transaction_id,
                z.date,
                &mut z.name,
                &mut z.document_number,
                &mut z.memo,
            )
        }
    };
    let line = metadata
        .bank_lines
        .get(table, record.raw_page_number, record.record_id);
    let line_memo = line.and_then(|l| l.memo.as_ref().map(Option::as_deref));
    let (document, description) = match table {
        Enterprise24AccountingTable::DepositLine => (
            line.and_then(|l| l.number.as_ref().map(Option::as_deref)),
            line_memo,
        ),
        Enterprise24AccountingTable::CheckLine => {
            let header = metadata.check_headers.lookup(master, date);
            (
                header.and_then(|h| h.document_number()),
                match line_memo {
                    Some(None) => header.and_then(|h| h.memo()),
                    value => value,
                },
            )
        }
        _ => return,
    };
    let resolved = line.and_then(|l| l.name).and_then(|r| match r {
        Some((kind, id)) => metadata.names.resolve(kind, id).map(Some),
        None => Some(None),
    });
    diagnostics.bank_names_unresolved += u64::from(resolved.is_none());
    diagnostics.bank_details_unavailable += u64::from(document.is_none() || description.is_none());
    *name = resolved.flatten().map(str::to_owned);
    *number = document.flatten().map(str::to_owned);
    *memo = description.flatten().map(str::to_owned);
}

impl TransactionId {
    pub(crate) fn from_enterprise24_record(master: u64) -> Self {
        Self::new(format!("enterprise24-txn-{master}")).expect("nonempty Enterprise transaction ID")
    }
}

fn normalized_disposition(
    table: Enterprise24AccountingTable,
    record: &Enterprise24PartialRecord,
    adaptation: EnterprisePostingAdaptation,
    identity_map: &BTreeMap<u32, AccountId>,
    decoder: &str,
) -> Result<PostingDisposition, NormalizationFailure> {
    let provenance = posting_provenance(table, record, decoder)?;
    match adaptation {
        EnterprisePostingAdaptation::Posting(row) => {
            let account_id = identity_map
                .get(
                    &u32::try_from(row.account_id)
                        .map_err(|_| NormalizationFailure::MissingAccountIdentity)?,
                )
                .cloned()
                .ok_or(NormalizationFailure::MissingAccountIdentity)?;
            let (side, minor_units) = if row.amount_cents > 0 {
                (DebitCredit::Debit, row.amount_cents)
            } else {
                (
                    DebitCredit::Credit,
                    row.amount_cents
                        .checked_abs()
                        .ok_or(NormalizationFailure::Other)?,
                )
            };
            let amount = DebitCreditAmount::new(side, minor_units)
                .map_err(|_| NormalizationFailure::Other)?;
            Ok(Posting::new(
                TransactionId::from_enterprise24_record(row.transaction_id),
                PostingId::new(format!(
                    "enterprise24-line-{}-{}",
                    table.id(),
                    row.target_id
                ))
                .map_err(|_| NormalizationFailure::Other)?,
                account_id,
                row.transaction_date,
                amount,
                CurrentState::Current,
                provenance,
                Some(row.transaction_type.source_label().to_owned()),
                None,
            )
            .into())
        }
        EnterprisePostingAdaptation::Excluded(exclusion) => {
            let reason = match exclusion {
                EnterprisePostingExclusion::NoPost { .. }
                | EnterprisePostingExclusion::MemorizedTransaction { .. }
                | EnterprisePostingExclusion::SourceOrLink { .. } => {
                    PostingExclusionReason::SourceOrLinkRow
                }
                EnterprisePostingExclusion::CanonicalZeroVoided { .. } => {
                    PostingExclusionReason::CanonicalZeroVoidedRow
                }
                EnterprisePostingExclusion::CanonicalZeroAmount {
                    target_id,
                    transaction_id,
                    account_id,
                    transaction_date,
                    transaction_type,
                } => {
                    // The adapter established all required monetary fields before
                    // this branch. Resolve the account here as well, so a zero
                    // row cannot bypass the same account-identity contract.
                    let account_id = identity_map
                        .get(
                            &u32::try_from(account_id)
                                .map_err(|_| NormalizationFailure::MissingAccountIdentity)?,
                        )
                        .cloned()
                        .ok_or(NormalizationFailure::MissingAccountIdentity)?;
                    if !matches!(
                        table,
                        Enterprise24AccountingTable::BillLine
                            | Enterprise24AccountingTable::BillPaymentCheckLine
                            | Enterprise24AccountingTable::CheckLine
                            | Enterprise24AccountingTable::DepositLine
                            | Enterprise24AccountingTable::GeneralJournalLine
                    ) {
                        return Ok(PostingExclusion::new(
                            provenance,
                            PostingExclusionReason::CanonicalZeroAmount,
                        )
                        .into());
                    }
                    return Ok(PostingExclusion::canonical_zero(crate::ZeroActivity {
                        transaction_id: TransactionId::from_enterprise24_record(transaction_id),
                        id: PostingId::new(format!("enterprise24-line-{}-{target_id}", table.id()))
                            .map_err(|_| NormalizationFailure::Other)?,
                        account_id,
                        date: transaction_date,
                        current_state: CurrentState::Current,
                        provenance,
                        transaction_type: Some(transaction_type.source_label().to_owned()),
                        name: None,
                        document_number: None,
                        memo: None,
                    })
                    .into());
                }
            };
            Ok(PostingExclusion::new(provenance, reason).into())
        }
    }
}

/// Pipeline construction failures that are invalid at the API boundary.
#[derive(Debug, Error, Eq, PartialEq)]
#[allow(missing_docs)] // Fields repeat the documented error payload.
pub enum Enterprise24AccountingPipelineError {
    /// A table scan was paired with a policy for another table.
    #[error("partial policy table {policy_table_id} does not match scan table {scan_table_id}")]
    ScanTableMismatch {
        scan_table_id: u32,
        policy_table_id: u32,
    },
    /// The supplied schema did not equal the table's sole attested storage layout.
    #[error("schema storage layout does not match Enterprise 24 policy for table {table_id}")]
    PolicyStorageMismatch { table_id: u32 },
    /// The table has a bounded physical grammar and must not be sent through
    /// the generic schema-prefix collector.
    #[error("Enterprise 24 table {table_id} requires its dedicated collector")]
    PolicyRequiresDedicatedCollector { table_id: u32 },
    /// General Journal header candidates did not agree on one physical row.
    #[error("General Journal header candidates did not reach byte consensus")]
    HeaderWitnessConsensusFailed,
    /// A consensus General Journal header did not satisfy its fixed framing.
    #[error("General Journal header witness did not satisfy its fixed framing")]
    HeaderWitnessParseFailed,
    /// Table-3040 header candidates did not yield one unique Bill master
    /// witness per physical header carrier.
    #[error("Bill header witnesses could not be resolved by candidate consensus")]
    BillHeaderWitnessResolutionFailed,
}

#[cfg(test)]
mod journal_store_test;

#[cfg(test)]
mod bill_store_test;

#[cfg(test)]
mod bill_terminal_tests;

#[cfg(test)]
mod bank_store_test;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Account, AccountType};
    use opensqlany::{ColumnDef, EnterpriseNumericToken, PartialRowValue, SaDate, Value};

    #[test]
    fn logical_carrier_coverage_requires_an_explicit_nonoverflowing_count() {
        let coverage = Enterprise24PartialTableCoverage {
            table_id: Enterprise24AccountingTable::BillLine.id(),
            resolved_records: u64::MAX,
            logical_non_row_carriers: 1,
            ..Enterprise24PartialTableCoverage::default()
        };
        assert!(!coverage.is_complete());
        assert!(
            !Enterprise24PartialTableCoverage {
                expected_logical_records: Some(0),
                ..coverage
            }
            .is_complete()
        );
        assert!(
            !Enterprise24PartialTableCoverage {
                table_id: Enterprise24AccountingTable::CheckLine.id(),
                resolved_records: 2,
                logical_non_row_carriers: 1,
                expected_logical_records: Some(3),
                ..Enterprise24PartialTableCoverage::default()
            }
            .is_complete()
        );
    }

    pub(super) fn partial(integer: i64) -> PartialDecodedRow {
        PartialDecodedRow {
            declared_size: 4,
            flags: 0,
            through_ordinal: 1,
            prefix_values: vec![PartialRowValue {
                column_index: 0,
                column_id: 1,
                value: Value::Integer(integer),
            }],
            boolean_values: Vec::new(),
            opaque_middle_len: 0,
        }
    }

    fn check_record<const N: usize>(
        target: u32,
        master: u32,
        account: u32,
        amount: [u8; N],
    ) -> Enterprise24PartialRecord {
        // Exact bounded terminal Check grammar: the source account is at
        // +0x1e and the monetary token begins at +0x53.
        let mut bytes = vec![0_u8; 0x53 + amount.len()];
        let declared_len = bytes.len() as u16;
        bytes[..2].copy_from_slice(&declared_len.to_le_bytes());
        bytes[3] = crate::MATERIALIZED_CHECK_POSTING_KIND;
        bytes[0x0c..0x10].copy_from_slice(&target.to_le_bytes());
        bytes[0x10..0x14].copy_from_slice(&master.to_le_bytes());
        bytes[0x14..0x18].copy_from_slice(&account.to_le_bytes());
        bytes[0x1e..0x22].copy_from_slice(&account.to_le_bytes());
        bytes[0x53..].copy_from_slice(&amount);
        Enterprise24PartialRecord {
            raw_page_number: 1,
            record_id: target as u16,
            partial: PartialDecodedRow {
                declared_size: bytes.len(),
                flags: 0,
                through_ordinal: 0,
                prefix_values: Vec::new(),
                boolean_values: Vec::new(),
                opaque_middle_len: bytes.len(),
            },
            bytes,
        }
    }

    pub(super) fn check_companion_record(
        target: u32,
        master: u32,
        length: usize,
    ) -> Enterprise24PartialRecord {
        let mut bytes = vec![0_u8; length];
        bytes[..2].copy_from_slice(&(length as u16).to_le_bytes());
        bytes[3] = crate::MATERIALIZED_CHECK_VOID_COMPANION_KIND;
        bytes[0x0c..0x10].copy_from_slice(&target.to_le_bytes());
        bytes[0x10..0x14].copy_from_slice(&master.to_le_bytes());
        Enterprise24PartialRecord {
            raw_page_number: 1,
            record_id: target as u16,
            partial: PartialDecodedRow {
                declared_size: bytes.len(),
                flags: 0,
                through_ordinal: 0,
                prefix_values: Vec::new(),
                boolean_values: Vec::new(),
                opaque_middle_len: bytes.len(),
            },
            bytes,
        }
    }

    pub(super) fn deposit_schema() -> RowSchema {
        let mut schema = RowSchema::new(vec![
            ColumnDef::new(1, "target_id", ColumnType::Integer, 4, false),
            ColumnDef::new(2, "transaction_id", ColumnType::Integer, 4, false),
            ColumnDef::new(3, "account_id", ColumnType::Integer, 4, true),
            ColumnDef::new(4, "transaction_date", ColumnType::Date, 4, true),
            ColumnDef::new(5, "amount_amt", ColumnType::Numeric, 20, true),
            ColumnDef::new(6, "is_no_post_bool", ColumnType::Boolean, 1, false),
            ColumnDef::new(
                7,
                "is_memorized_transaction_bool",
                ColumnType::Boolean,
                1,
                false,
            ),
            ColumnDef::new(8, "is_source_bool", ColumnType::Boolean, 1, false),
            ColumnDef::new(9, "is_split_bool", ColumnType::Boolean, 1, false),
        ]);
        schema.numeric_layout = NumericLayout::EnterpriseMaterializedRaw;
        schema
    }

    #[allow(clippy::too_many_arguments)]
    fn deposit_record(
        record_id: u16,
        target: i64,
        transaction: i64,
        kind: u8,
        len: usize,
        account: Option<i64>,
        amount: Option<(u8, u8)>,
        source: bool,
        split: bool,
    ) -> Enterprise24PartialRecord {
        let mut bytes = vec![0_u8; len];
        bytes[..2].copy_from_slice(&(len as u16).to_le_bytes());
        bytes[3] = kind;
        bytes[8..12].copy_from_slice(&(target as u32).to_le_bytes());
        bytes[12..16].copy_from_slice(&(transaction as u32).to_le_bytes());
        let values = vec![
            Value::Integer(target),
            Value::Integer(transaction),
            account.map_or(Value::Null, Value::Integer),
            Value::Date(SaDate {
                raw_minutes: 194_516_640,
            }),
            amount.map_or(Value::Null, |(marker, digit)| {
                Value::EnterpriseNumeric(EnterpriseNumericToken {
                    marker,
                    digits: vec![digit],
                })
            }),
            Value::Boolean(false),
            Value::Boolean(false),
            Value::Boolean(source),
            Value::Boolean(split),
        ];
        Enterprise24PartialRecord {
            raw_page_number: 1,
            record_id,
            partial: PartialDecodedRow {
                declared_size: len,
                flags: 0,
                through_ordinal: 5,
                prefix_values: values
                    .iter()
                    .take(5)
                    .cloned()
                    .enumerate()
                    .map(|(column_index, value)| PartialRowValue {
                        column_index,
                        column_id: (column_index + 1) as u32,
                        value,
                    })
                    .collect(),
                boolean_values: values
                    .iter()
                    .skip(5)
                    .cloned()
                    .enumerate()
                    .map(|(offset, value)| PartialRowValue {
                        column_index: offset + 5,
                        column_id: (offset + 6) as u32,
                        value,
                    })
                    .collect(),
                opaque_middle_len: 0,
            },
            bytes,
        }
    }

    fn deposit_header_70(
        record_id: u16,
        target: i64,
        transaction: i64,
    ) -> Enterprise24PartialRecord {
        deposit_record(
            record_id,
            target,
            transaction,
            0x70,
            108,
            None,
            None,
            false,
            true,
        )
    }

    fn deposit_header_71(
        record_id: u16,
        target: i64,
        transaction: i64,
    ) -> Enterprise24PartialRecord {
        deposit_record(
            record_id,
            target,
            transaction,
            0x71,
            112,
            None,
            None,
            false,
            false,
        )
    }

    fn valid_70_group(transaction: i64) -> Vec<Enterprise24PartialRecord> {
        vec![
            deposit_header_70(1, 101, transaction),
            deposit_record(
                2,
                102,
                transaction,
                0xe1,
                80,
                Some(10),
                Some((0xbf, 10)),
                true,
                true,
            ),
            deposit_record(
                3,
                103,
                transaction,
                0xf1,
                80,
                Some(11),
                Some((0x3f, 5)),
                false,
                true,
            ),
            deposit_record(
                4,
                104,
                transaction,
                0xf1,
                80,
                Some(12),
                Some((0x3f, 5)),
                false,
                true,
            ),
        ]
    }

    fn valid_71_group(transaction: i64) -> Vec<Enterprise24PartialRecord> {
        vec![
            deposit_header_71(5, 201, transaction),
            deposit_record(6, 202, transaction, 0xe1, 80, Some(13), None, true, false),
        ]
    }

    #[test]
    fn policies_are_versioned_and_mark_general_journal_as_dedicated() {
        let check =
            enterprise24_r21_partial_table_policy(Enterprise24AccountingTable::CheckLine).unwrap();
        assert_eq!(check.through_ordinal, Some(33));
        assert_eq!(check.status, Enterprise24PartialPolicyStatus::Partial);
        assert_eq!(
            check.storage,
            Some(CHECK_PREFIX_ONE_DECLARED_4096_POINTER_16)
        );
        let general_journal =
            enterprise24_r21_partial_table_policy(Enterprise24AccountingTable::GeneralJournalLine)
                .unwrap();
        assert_eq!(
            general_journal.status,
            Enterprise24PartialPolicyStatus::Partial
        );
        assert_eq!(general_journal.through_ordinal, None);
        assert_eq!(general_journal.storage, None);
    }

    #[test]
    fn deposit_nonposting_headers_require_the_two_complete_proven_topologies() {
        let schema = deposit_schema();
        let mut records = valid_70_group(1000);
        records.extend(valid_71_group(2000));
        let headers = deposit_nonposting_header_record_ids(&records, &schema).unwrap();
        assert_eq!(headers, BTreeSet::from([(1, 1), (1, 5)]));
        assert_eq!(
            validate_deposit_master_balances(&records, &schema, &headers),
            Ok(())
        );
        assert!(
            validate_partial_zero_families(
                Enterprise24AccountingTable::DepositLine,
                &records,
                &schema,
                &headers,
            )
            .is_ok()
        );
        assert!(
            validate_partial_zero_families(
                Enterprise24AccountingTable::DepositLine,
                &records,
                &schema,
                &BTreeSet::new(),
            )
            .is_err()
        );
    }

    #[test]
    fn deposit_nonposting_header_classifier_rejects_every_missing_or_changed_evidence_gate() {
        let schema = deposit_schema();

        let mut missing_counterpart = valid_70_group(1000);
        missing_counterpart.pop();
        assert!(deposit_nonposting_header_record_ids(&missing_counterpart, &schema).is_err());

        let mut unbalanced = valid_70_group(1000);
        unbalanced[3] = deposit_record(
            4,
            104,
            1000,
            0xf1,
            80,
            Some(12),
            Some((0x3f, 4)),
            false,
            true,
        );
        assert!(deposit_nonposting_header_record_ids(&unbalanced, &schema).is_err());

        let mut wrong_split = valid_70_group(1000);
        wrong_split[0] = deposit_record(1, 101, 1000, 0x70, 108, None, None, false, false);
        assert!(deposit_nonposting_header_record_ids(&wrong_split, &schema).is_err());

        let mut duplicate_target = valid_70_group(1000);
        duplicate_target[1] = deposit_record(
            2,
            101,
            1000,
            0xe1,
            80,
            Some(10),
            Some((0xbf, 10)),
            true,
            true,
        );
        assert!(deposit_nonposting_header_record_ids(&duplicate_target, &schema).is_err());

        let mut cross_transaction_duplicate = valid_70_group(1000);
        cross_transaction_duplicate.extend(valid_71_group(2000));
        cross_transaction_duplicate[4] = deposit_header_71(5, 101, 2000);
        assert!(
            deposit_nonposting_header_record_ids(&cross_transaction_duplicate, &schema).is_err()
        );

        let mut nonnull_header_account = valid_71_group(2000);
        nonnull_header_account[0] =
            deposit_record(5, 201, 2000, 0x71, 112, Some(13), None, false, false);
        assert!(deposit_nonposting_header_record_ids(&nonnull_header_account, &schema).is_err());

        let mut header_71_with_posting = valid_71_group(2000);
        header_71_with_posting[1] = deposit_record(
            6,
            202,
            2000,
            0xe1,
            80,
            Some(13),
            Some((0xbf, 1)),
            true,
            false,
        );
        assert!(deposit_nonposting_header_record_ids(&header_71_with_posting, &schema).is_err());

        let mut wrong_envelope = valid_70_group(1000);
        wrong_envelope[0].bytes[0] = 0;
        assert!(
            deposit_nonposting_header_record_ids(&wrong_envelope, &schema)
                .unwrap()
                .is_empty()
        );

        let mut bad_provenance = valid_70_group(1000);
        bad_provenance[0].partial.prefix_values[0].column_id = 999;
        assert!(deposit_nonposting_header_record_ids(&bad_provenance, &schema).is_err());
    }

    #[test]
    fn deposit_master_balance_gate_rejects_cross_master_cancellation() {
        let schema = deposit_schema();
        let records = vec![
            deposit_record(
                10,
                301,
                3000,
                0xe1,
                80,
                Some(10),
                Some((0xbf, 1)),
                true,
                true,
            ),
            deposit_record(
                11,
                401,
                4000,
                0xe1,
                80,
                Some(11),
                Some((0x3f, 1)),
                true,
                true,
            ),
        ];
        assert_eq!(
            validate_deposit_master_balances(&records, &schema, &BTreeSet::new()),
            Err(DepositTableValidationError::Unbalanced)
        );
    }

    #[test]
    fn deposit_neutral_zero_can_share_a_balanced_monetary_family() {
        let schema = deposit_schema();
        let mut zero = deposit_record(1, 101, 100, 0xe1, 80, Some(7), None, true, true);
        zero.partial.prefix_values[4].value = Value::EnterpriseNumeric(EnterpriseNumericToken {
            marker: 0x81,
            digits: vec![],
        });
        let debit = deposit_record(2, 102, 100, 0xf1, 80, Some(8), Some((0xbf, 1)), false, true);
        let credit = deposit_record(3, 103, 100, 0xf1, 80, Some(9), Some((0x3f, 1)), false, true);
        let valid = vec![zero, debit, credit];
        let check = |rows: &[Enterprise24PartialRecord]| {
            validate_partial_zero_families(
                Enterprise24AccountingTable::DepositLine,
                rows,
                &schema,
                &BTreeSet::new(),
            )
        };
        assert!(check(&valid).is_ok());
        assert!(check(&valid[..1]).is_ok());
        assert!(check(&valid[..2]).is_err());
        let mut duplicate = valid.clone();
        duplicate.push(valid[0].clone());
        assert!(check(&duplicate).is_err());
        let mut wrong_date = valid.clone();
        wrong_date[1].partial.prefix_values[3].value = Value::Date(SaDate {
            raw_minutes: 194_518_080,
        });
        assert!(check(&wrong_date).is_err());
        let mut across_masters = valid.clone();
        across_masters[2].partial.prefix_values[1].value = Value::Integer(200);
        assert!(check(&across_masters).is_err());
        let mut malformed = valid.clone();
        malformed[0].partial.prefix_values[4].value = Value::Null;
        malformed[0].partial.boolean_values[2].value = Value::Boolean(false);
        assert!(check(&malformed).is_err());
        let accounts = BTreeMap::from([(7, AccountId::new("sample-zero-account").unwrap())]);
        let adaptation = adapt_enterprise_posting_row_partial(
            Enterprise24AccountingTable::DepositLine,
            &schema,
            &valid[0].partial,
        )
        .unwrap();
        let disposition = normalized_disposition(
            Enterprise24AccountingTable::DepositLine,
            &valid[0],
            adaptation.clone(),
            &accounts,
            "sample-decoder",
        )
        .unwrap();
        assert!(matches!(disposition, PostingDisposition::Excluded(_)));
        assert!(matches!(
            normalized_disposition(
                Enterprise24AccountingTable::DepositLine,
                &valid[0],
                adaptation,
                &BTreeMap::new(),
                "sample-decoder"
            ),
            Err(NormalizationFailure::MissingAccountIdentity)
        ));
    }

    #[test]
    fn missing_required_general_journal_policy_blocks_a_ledger_without_fabricating_success() {
        let account_policy =
            enterprise24_r21_partial_table_policy(Enterprise24AccountingTable::AccountUser)
                .unwrap();
        let account_rows = Enterprise24PartialTableRows {
            policy: account_policy,
            records: Vec::new(),
            coverage: Enterprise24PartialTableCoverage {
                table_id: account_policy.table.id(),
                ..Enterprise24PartialTableCoverage::default()
            },
        };
        let result = build_enterprise24_accounting_pipeline(
            SourceSnapshotId::new("synthetic-mini-store").unwrap(),
            &[],
            &account_rows,
            &[],
            &BTreeMap::new(),
        );
        assert!(result.ledger.is_none());
        assert!(
            result.diagnostics.blockers.contains(
                &Enterprise24AccountingPipelineBlocker::UnsupportedTable { table_id: 3078 }
            )
        );
    }

    #[test]
    fn unresolved_coverage_is_a_distinct_final_blocker() {
        let coverage = Enterprise24PartialTableCoverage {
            table_id: 3047,
            unresolved_records: 1,
            ..Enterprise24PartialTableCoverage::default()
        };
        assert!(!coverage.complete());
    }

    #[test]
    fn coverage_rejects_duplicate_and_policy_mismatched_table_claims() {
        let mut diagnostics = Enterprise24AccountingCoverageDiagnostics::default();
        let coverage = Enterprise24PartialTableCoverage {
            table_id: Enterprise24AccountingTable::CheckLine.id(),
            ..Enterprise24PartialTableCoverage::default()
        };
        add_table_coverage(
            &mut diagnostics,
            Enterprise24AccountingTable::CheckLine.id(),
            &coverage,
        );
        add_table_coverage(
            &mut diagnostics,
            Enterprise24AccountingTable::CheckLine.id(),
            &coverage,
        );
        add_table_coverage(
            &mut diagnostics,
            Enterprise24AccountingTable::BillLine.id(),
            &coverage,
        );
        assert!(diagnostics.blockers.contains(
            &Enterprise24AccountingPipelineBlocker::DuplicateTableCoverage {
                table_id: Enterprise24AccountingTable::CheckLine.id(),
            }
        ));
        assert!(diagnostics.blockers.contains(
            &Enterprise24AccountingPipelineBlocker::TablePolicyCoverageMismatch {
                policy_table_id: Enterprise24AccountingTable::BillLine.id(),
                coverage_table_id: Enterprise24AccountingTable::CheckLine.id(),
            }
        ));
    }

    #[test]
    fn direct_check_master_balance_gate_requires_each_master_to_net_zero() {
        // Same base-100 magnitude, opposite calibrated sign markers.
        let debit = check_record(10, 100, 7, [2, 0xbf, 1, 23]);
        let credit = check_record(11, 100, 8, [2, 0x3f, 1, 23]);
        assert!(validate_check_master_balances(&[debit.clone(), credit]).is_ok());

        let unbalanced_credit = check_record(11, 100, 8, [2, 0x3f, 1, 24]);
        assert!(validate_check_master_balances(&[debit, unbalanced_credit]).is_err());
    }

    #[test]
    fn materialized_check_companion_requires_exact_family_and_resolved_accounts() {
        let master = 100;
        let records = vec![
            check_companion_record(
                103,
                master,
                crate::MATERIALIZED_CHECK_VOID_COMPANION_LONG_LEN,
            ),
            check_record(101, master, 7, [0, 0x81]),
            check_record(102, master, 8, [0, 0x81]),
        ];
        let rows = Enterprise24PartialTableRows {
            policy: enterprise24_r21_partial_table_policy(Enterprise24AccountingTable::CheckLine)
                .unwrap(),
            records: records.clone(),
            coverage: Enterprise24PartialTableCoverage::default(),
        };
        let accounts = BTreeMap::from([
            (7, AccountId::new("companion-zero-account-7").unwrap()),
            (8, AccountId::new("companion-zero-account-8").unwrap()),
        ]);
        let selected = try_materialized_check_dispositions(
            &rows,
            &deposit_schema(),
            &accounts,
            &Default::default(),
        )
        .unwrap();
        assert_eq!(selected.len(), 3);
        assert!(
            selected
                .iter()
                .all(|item| matches!(item, PostingDisposition::Excluded(_)))
        );

        let mut duplicate = records.clone();
        duplicate.push(check_companion_record(
            104,
            master,
            crate::MATERIALIZED_CHECK_VOID_COMPANION_LONG_LEN,
        ));
        let duplicate_rows = Enterprise24PartialTableRows {
            policy: rows.policy,
            records: duplicate,
            coverage: Enterprise24PartialTableCoverage::default(),
        };
        assert!(
            try_materialized_check_dispositions(
                &duplicate_rows,
                &deposit_schema(),
                &accounts,
                &Default::default()
            )
            .is_err()
        );

        let collision_rows = Enterprise24PartialTableRows {
            policy: rows.policy,
            records: vec![
                check_companion_record(
                    101,
                    master,
                    crate::MATERIALIZED_CHECK_VOID_COMPANION_LONG_LEN,
                ),
                check_record(101, master, 7, [0, 0x81]),
                check_record(102, master, 8, [0, 0x81]),
            ],
            coverage: Enterprise24PartialTableCoverage::default(),
        };
        assert!(
            try_materialized_check_dispositions(
                &collision_rows,
                &deposit_schema(),
                &accounts,
                &Default::default()
            )
            .is_err()
        );
    }

    #[test]
    fn materialized_neutral_zero_only_check_family_is_not_a_void_claim() {
        let rows = Enterprise24PartialTableRows {
            policy: enterprise24_r21_partial_table_policy(Enterprise24AccountingTable::CheckLine)
                .unwrap(),
            records: vec![
                check_record(101, 100, 7, [0, 0x81]),
                check_record(102, 101, 8, [0, 0x81]),
            ],
            coverage: Enterprise24PartialTableCoverage::default(),
        };
        let accounts = BTreeMap::from([
            (7, AccountId::new("neutral-zero-account-7").unwrap()),
            (8, AccountId::new("neutral-zero-account-8").unwrap()),
        ]);
        let dispositions = try_materialized_check_dispositions(
            &rows,
            &deposit_schema(),
            &accounts,
            &Default::default(),
        )
        .unwrap();
        assert_eq!(dispositions.len(), 2);
        assert!(
            dispositions
                .iter()
                .all(|item| matches!(item, PostingDisposition::Excluded(_)))
        );
    }

    #[test]
    fn materialized_unbalanced_check_master_with_zero_row_stays_blocked() {
        let rows = Enterprise24PartialTableRows {
            policy: enterprise24_r21_partial_table_policy(Enterprise24AccountingTable::CheckLine)
                .unwrap(),
            records: vec![
                check_record(101, 100, 7, [0, 0x81]),
                check_record(102, 100, 8, [2, 0xbf, 1, 23]),
            ],
            coverage: Enterprise24PartialTableCoverage::default(),
        };
        assert!(
            try_materialized_check_dispositions(
                &rows,
                &deposit_schema(),
                &BTreeMap::new(),
                &Default::default()
            )
            .is_err()
        );
    }

    #[test]
    fn ordinary_balanced_check_master_can_include_a_neutral_zero_row() {
        let mut rows = Enterprise24PartialTableRows {
            policy: enterprise24_r21_partial_table_policy(Enterprise24AccountingTable::CheckLine)
                .unwrap(),
            records: vec![
                check_record(101, 100, 7, [0, 0x81]),
                check_record(102, 100, 7, [2, 0xbf, 1, 23]),
                check_record(103, 100, 8, [2, 0x3f, 1, 23]),
            ],
            coverage: Enterprise24PartialTableCoverage::default(),
        };
        let accounts = BTreeMap::from([
            (7, AccountId::new("mixed-check-account-7").unwrap()),
            (8, AccountId::new("mixed-check-account-8").unwrap()),
        ]);
        let dispositions = try_materialized_check_dispositions(
            &rows,
            &deposit_schema(),
            &accounts,
            &Default::default(),
        )
        .unwrap();
        assert_eq!(dispositions.len(), 3);
        assert_eq!(
            dispositions
                .iter()
                .filter(|row| matches!(row, PostingDisposition::Excluded(_)))
                .count(),
            1
        );
        // The same balanced monetary legs cannot validate a void companion.
        rows.records.push(check_companion_record(
            104,
            100,
            crate::MATERIALIZED_CHECK_VOID_COMPANION_LONG_LEN,
        ));
        assert!(
            try_materialized_check_dispositions(
                &rows,
                &deposit_schema(),
                &accounts,
                &Default::default()
            )
            .is_err()
        );
    }

    pub(super) fn schema_check_record(
        target: u32,
        master: u32,
        account: i64,
        zero: bool,
    ) -> Enterprise24PartialRecord {
        // The shared synthetic schema contains the named monetary prefix and
        // Boolean sidecar consumed by the Check adapter. Raw carrier parsing
        // is tested separately; these fixtures exercise the validated prefix.
        let mut record = deposit_record(
            target as u16,
            i64::from(target),
            i64::from(master),
            crate::MATERIALIZED_CHECK_POSTING_KIND,
            85,
            Some(account),
            Some((0xbf, 1)),
            false,
            false,
        );
        if zero {
            record.partial.prefix_values[4].value =
                Value::EnterpriseNumeric(EnterpriseNumericToken {
                    marker: 0x81,
                    digits: Vec::new(),
                });
        }
        record
    }

    fn compact_check_schema() -> RowSchema {
        let mut schema = RowSchema::new(vec![
            ColumnDef::new(1, "target_id", ColumnType::Integer, 4, false),
            ColumnDef::new(2, "transaction_id", ColumnType::Integer, 4, false),
            ColumnDef::new(3, "account_id", ColumnType::Integer, 4, true),
            ColumnDef::new(4, "transaction_date", ColumnType::Date, 4, true),
            ColumnDef::new(5, "transaction_view_type", ColumnType::SmallInt, 2, true),
            ColumnDef::new(11, "next_target_id", ColumnType::Integer, 4, true),
            ColumnDef::new(14, "sibling_account_id", ColumnType::Integer, 4, true),
            ColumnDef::new(25, "amount_amt", ColumnType::Numeric, 20, true),
            ColumnDef::new(26, "is_source_bool", ColumnType::Boolean, 1, false),
            ColumnDef::new(27, "is_no_post_bool", ColumnType::Boolean, 1, false),
            ColumnDef::new(
                28,
                "is_memorized_transaction_bool",
                ColumnType::Boolean,
                1,
                false,
            ),
            ColumnDef::new(33, "is_split_bool", ColumnType::Boolean, 1, false),
        ]);
        schema.numeric_layout = NumericLayout::EnterpriseMaterializedRaw;
        schema
    }

    fn compact_check_record(
        target: u32,
        master: u32,
        next: u32,
        sibling: u32,
    ) -> Enterprise24PartialRecord {
        let mut bytes = vec![0_u8; 151];
        bytes[..2].copy_from_slice(&151_u16.to_le_bytes());
        bytes[3] = crate::MATERIALIZED_CHECK_VOID_COMPANION_KIND;
        bytes[0x0c..0x10].copy_from_slice(&target.to_le_bytes());
        bytes[0x10..0x14].copy_from_slice(&master.to_le_bytes());
        let prefix = vec![
            (1, Value::Integer(i64::from(target))),
            (2, Value::Integer(i64::from(master))),
            (3, Value::Null),
            (
                4,
                Value::Date(SaDate {
                    raw_minutes: 194_516_640,
                }),
            ),
            (5, Value::Integer(3)),
            (11, Value::Integer(i64::from(next))),
            (14, Value::Integer(i64::from(sibling))),
            (25, Value::Null),
        ]
        .into_iter()
        .enumerate()
        .map(|(column_index, (column_id, value))| PartialRowValue {
            column_index,
            column_id,
            value,
        })
        .collect();
        let boolean_values = [(26, false), (27, false), (28, false), (33, true)]
            .into_iter()
            .enumerate()
            .map(|(offset, (column_id, value))| PartialRowValue {
                column_index: offset + 8,
                column_id,
                value: Value::Boolean(value),
            })
            .collect();
        Enterprise24PartialRecord {
            raw_page_number: 1,
            record_id: target as u16,
            bytes,
            partial: PartialDecodedRow {
                declared_size: 151,
                flags: 0,
                through_ordinal: 33,
                prefix_values: prefix,
                boolean_values,
                opaque_middle_len: 0,
            },
        }
    }

    fn compact_schema_posting(
        target: u32,
        master: u32,
        account: u32,
        marker: u8,
    ) -> Enterprise24PartialRecord {
        let mut record = compact_check_record(target, master, target + 100, account);
        record.bytes.resize(85, 0);
        record.bytes[..2].copy_from_slice(&85_u16.to_le_bytes());
        record.bytes[3] = crate::MATERIALIZED_CHECK_POSTING_KIND;
        record.partial.prefix_values = vec![
            (1, Value::Integer(i64::from(target))),
            (2, Value::Integer(i64::from(master))),
            (3, Value::Integer(i64::from(account))),
            (
                4,
                Value::Date(SaDate {
                    raw_minutes: 194_516_640,
                }),
            ),
            (5, Value::Integer(3)),
            (11, Value::Null),
            (14, Value::Null),
            (
                25,
                Value::EnterpriseNumeric(EnterpriseNumericToken {
                    marker,
                    digits: vec![1],
                }),
            ),
        ]
        .into_iter()
        .enumerate()
        .map(|(column_index, (column_id, value))| PartialRowValue {
            column_index,
            column_id,
            value,
        })
        .collect();
        record.partial.boolean_values = [(26, false), (27, false), (28, false), (33, true)]
            .into_iter()
            .enumerate()
            .map(|(offset, (column_id, value))| PartialRowValue {
                column_index: offset + 8,
                column_id,
                value: Value::Boolean(value),
            })
            .collect();
        record
    }

    #[test]
    fn posted_check_chain_and_void_check_keep_separate_gl_activity() {
        use super::journal_store_test::{
            append_columns, append_page, append_row, append_table, schema_for,
        };
        use crate::check_documents::tests::{sample_header, sample_line};
        use crate::{
            EnterprisePageTransformKey, MaterializedPostingDate, collect_materialized_syscolumns,
            collect_materialized_systables, scan_enterprise_table_store,
        };
        use opensqlany::{MATERIALIZED_TABLE_PAGE_LEN, PageStore};

        let day = MaterializedPostingDate::from_ymd(2003, 7, 9).unwrap();
        let table = Enterprise24AccountingTable::CheckLine;
        let targets = [501, 89, 675, 207];
        let (header, lines) =
            crate::check_split_links::tests::chain_fixture(70, targets, [11, 12], day.raw_bits());
        let mut bytes = vec![0; MATERIALIZED_TABLE_PAGE_LEN];
        let catalog = include_str!("enterprise24_accounting_pipeline/bank_catalog.txt");
        append_columns(&mut bytes, catalog, table.id());
        // Two Check families share one physical page. The logical next-target order
        // differs from both the directory slots and the numerical target IDs.
        let mut line_table = crate::systable::tests::synth_row(
            table.id(),
            table.id().into(),
            0,
            [1, 2, 3, 4],
            "abmc_check_lineitem",
        );
        let void_header = sample_header(200, day.raw_bits(), None, None, Some(b"Voided check"));
        let void_targets = [201, 202];
        let zero_source = sample_line(
            200,
            void_targets[0],
            11,
            day.raw_bits(),
            &[0, 0x81],
            None,
            true,
        );
        let zero_split = sample_line(
            200,
            void_targets[1],
            12,
            day.raw_bits(),
            &[0, 0x81],
            None,
            false,
        );
        let companion =
            check_companion_record(203, 200, crate::MATERIALIZED_CHECK_VOID_COMPANION_LEN);
        line_table[10..18].copy_from_slice(&7u64.to_le_bytes());
        line_table[22..26].copy_from_slice(&1u32.to_le_bytes());
        append_row(&mut bytes, 1, &line_table);
        append_page(
            &mut bytes,
            table.id(),
            &[
                &lines[2],
                &zero_source,
                &lines[0],
                &companion.bytes,
                &lines[3],
                &lines[1],
                &zero_split,
            ],
        );
        append_table(&mut bytes, 3045, "abmc_check_header", 2);
        append_columns(&mut bytes, catalog, 3045);
        append_row(&mut bytes, 3045, &header);
        append_row(&mut bytes, 3045, &void_header);
        append_table(&mut bytes, 3144, "abmc_vendor_user", 1);
        append_columns(
            &mut bytes,
            include_str!("enterprise24_accounting_pipeline/journal_catalog.txt"),
            3144,
        );
        append_row(
            &mut bytes,
            3144,
            &crate::journal_names::tests::sample_vendor(7, b"Sample payee"),
        );

        let store = PageStore::from_bytes(bytes).unwrap();
        let key = EnterprisePageTransformKey::from_high_word(0x019f);
        let scan = scan_enterprise_table_store(&store, key).unwrap();
        let tables = collect_materialized_systables(&store, key).unwrap();
        let columns = collect_materialized_syscolumns(&store, key).unwrap();
        let metadata = PostingMetadata::from_store(&store, key, &scan, &tables, &columns.columns);
        let schema = schema_for(table, &columns);
        let rows = collect_enterprise24_check_prefix_table_rows(
            &scan.for_table(table.id()).unwrap(),
            &schema,
            tables.table(table.id()).unwrap().into(),
        )
        .unwrap();
        assert!(rows.coverage.is_complete());
        let accounts = [
            Account::new(
                AccountId::new("bank").unwrap(),
                "Bank",
                AccountType::Asset,
                true,
            )
            .unwrap(),
            Account::new(
                AccountId::new("expense").unwrap(),
                "Expense",
                AccountType::Expense,
                true,
            )
            .unwrap(),
        ];
        let identities =
            BTreeMap::from([(11, accounts[0].id.clone()), (12, accounts[1].id.clone())]);
        let select = |input: &Enterprise24PartialTableRows,
                      links: &crate::check_split_links::CheckSplitLinks| {
            try_materialized_check_dispositions(input, &schema, &identities, links)
                .or_else(|_| try_partial_check_dispositions(input, &schema, &identities, links))
        };
        assert!(select(&rows, &Default::default()).is_err());
        let mut missing_zero_split = rows.clone();
        missing_zero_split
            .records
            .retain(|record| record.bytes != zero_split);
        assert_eq!(missing_zero_split.records.len(), 6);
        assert!(select(&missing_zero_split, &metadata.check_split_links).is_err());
        // A balanced pair is insufficient if the selected decoder disagrees
        // with the amounts corroborated by the complete split family.
        let changed_amounts = prepare_check_dispositions(
            &rows,
            &schema,
            &identities,
            &metadata.check_split_links,
            |record| {
                let mut observation =
                    adapt_enterprise_posting_row_partial(table, &schema, &record.partial)
                        .map_err(|_| ())?;
                if let EnterprisePostingAdaptation::Posting(row) = &mut observation {
                    row.amount_cents *= 2;
                }
                Ok(observation)
            },
        );
        assert!(changed_amounts.is_err());
        let mut selected = select(&rows, &metadata.check_split_links).unwrap();
        assert_eq!(selected.len(), 7);
        let mut diagnostics = Enterprise24AccountingCoverageDiagnostics::default();
        for (row, disposition) in rows.records.iter().zip(&mut selected) {
            enrich_bank_disposition(table, row, disposition, &metadata, &mut diagnostics);
            if let PostingDisposition::Excluded(exclusion) = disposition
                && exclusion.zero_activity().is_none()
            {
                assert_eq!(exclusion.reason(), PostingExclusionReason::SourceOrLinkRow);
            }
        }

        let snapshot = SourceSnapshotId::new("sample-check-chain").unwrap();
        let decoder = DecoderIdentity::new("sample-decoder").unwrap();
        let chart = DecodedAccounts::new(
            snapshot.clone(),
            decoder.clone(),
            accounts,
            CompleteCoverage::new(2, 2).unwrap(),
        )
        .unwrap();
        let postings = DecodedPostings::new(
            snapshot,
            decoder,
            selected,
            CompleteCoverage::new(7, 7).unwrap(),
        )
        .unwrap();
        let ledger = LedgerAdapter::build(chart, postings).unwrap();
        let day = day.accounting_date();
        let gl = ledger.general_ledger_as_of(day).unwrap();
        let (desktop, zero_rows) = ledger.general_ledger_with_zero_activity_as_of(day).unwrap();
        assert_eq!(gl, desktop);
        let activity: Vec<_> = zero_rows
            .iter()
            .map(|r| (r.activity.id.as_str(), r.account.id.as_str()))
            .collect();
        assert_eq!(
            activity,
            [
                (
                    format!("enterprise24-line-3047-{}", void_targets[0]).as_str(),
                    "bank"
                ),
                (
                    format!("enterprise24-line-3047-{}", void_targets[1]).as_str(),
                    "expense"
                ),
            ]
        );
        let actual: Vec<_> = gl
            .entries
            .iter()
            .map(|entry| {
                let p = &entry.posting;
                assert_eq!(p.document_number.as_deref(), Some("0007"));
                assert_eq!(p.name.as_deref(), Some("Sample payee"));
                (
                    p.id.as_str(),
                    p.account_id.as_str(),
                    p.signed_minor_units,
                    p.memo.as_deref(),
                )
            })
            .collect();
        let bank_id = format!("enterprise24-line-3047-{}", targets[0]);
        let detail_id = format!("enterprise24-line-3047-{}", targets[3]);
        assert_eq!(
            actual,
            [
                (bank_id.as_str(), "bank", -700, Some("Bank line")),
                (detail_id.as_str(), "expense", 700, Some("Expense line")),
            ]
        );
    }

    #[test]
    fn compact_check_source_link_requires_exact_schema_and_retained_balanced_target() {
        let schema = compact_check_schema();
        let accounts = BTreeMap::from([
            (7, AccountId::new("compact-source-account").unwrap()),
            (8, AccountId::new("compact-next-account").unwrap()),
            (9, AccountId::new("compact-unrelated-account").unwrap()),
        ]);
        let rows = |records| Enterprise24PartialTableRows {
            policy: enterprise24_r21_partial_table_policy(Enterprise24AccountingTable::CheckLine)
                .unwrap(),
            records,
            coverage: Enterprise24PartialTableCoverage::default(),
        };
        let source = compact_check_record(1, 10, 2, 7);
        let valid = rows(vec![
            source.clone(),
            compact_schema_posting(2, 10, 8, 0xbf),
            compact_schema_posting(3, 10, 7, 0x3f),
        ]);
        assert!(
            try_partial_check_dispositions(&valid, &schema, &accounts, &Default::default()).is_ok()
        );

        let mut wrong_kind = source.clone();
        wrong_kind.bytes[3] = 0x63;
        let mut missing_next = source.clone();
        missing_next.partial.prefix_values[5].value = Value::Null;
        let mut source_flag = source;
        source_flag.partial.boolean_values[0].value = Value::Boolean(true);
        for invalid in [wrong_kind, missing_next, source_flag] {
            assert!(
                try_partial_check_dispositions(
                    &rows(vec![
                        invalid,
                        compact_schema_posting(2, 10, 8, 0xbf),
                        compact_schema_posting(3, 10, 7, 0x3f)
                    ]),
                    &schema,
                    &accounts,
                    &Default::default()
                )
                .is_err()
            );
        }
        let mut nonnull_account = compact_check_record(1, 10, 2, 7);
        nonnull_account.partial.prefix_values[2].value = Value::Integer(7);
        let mut nonnull_amount = compact_check_record(1, 10, 2, 7);
        nonnull_amount.partial.prefix_values[7].value =
            Value::EnterpriseNumeric(EnterpriseNumericToken {
                marker: 0xbf,
                digits: vec![1],
            });
        for invalid in [nonnull_account, nonnull_amount] {
            assert!(
                try_partial_check_dispositions(
                    &rows(vec![
                        invalid,
                        compact_schema_posting(2, 10, 8, 0xbf),
                        compact_schema_posting(3, 10, 7, 0x3f),
                    ]),
                    &schema,
                    &accounts,
                    &Default::default()
                )
                .is_err()
            );
        }
        assert!(
            try_partial_check_dispositions(
                &rows(vec![
                    compact_check_record(1, 10, 2, 99),
                    compact_schema_posting(2, 10, 8, 0xbf),
                    compact_schema_posting(3, 10, 7, 0x3f)
                ]),
                &schema,
                &accounts,
                &Default::default()
            )
            .is_err()
        );
        // The counterpart cannot be the retained next row's account.
        assert!(
            try_partial_check_dispositions(
                &rows(vec![
                    compact_check_record(1, 10, 2, 8),
                    compact_schema_posting(2, 10, 8, 0xbf),
                    compact_schema_posting(3, 10, 7, 0x3f),
                ]),
                &schema,
                &accounts,
                &Default::default()
            )
            .is_err()
        );
        // Distinct compact sources cannot share a retained next target.
        assert!(
            try_partial_check_dispositions(
                &rows(vec![
                    compact_check_record(1, 10, 2, 7),
                    compact_check_record(4, 10, 2, 7),
                    compact_schema_posting(2, 10, 8, 0xbf),
                    compact_schema_posting(3, 10, 7, 0x3f),
                ]),
                &schema,
                &accounts,
                &Default::default()
            )
            .is_err()
        );
        assert!(
            try_partial_check_dispositions(
                &rows(vec![
                    compact_check_record(1, 10, 2, 7),
                    compact_schema_posting(2, 10, 8, 0xbf),
                    compact_schema_posting(2, 10, 7, 0x3f),
                ]),
                &schema,
                &accounts,
                &Default::default()
            )
            .is_err()
        );
        // A chart-resolved sibling still needs a retained row in this exact
        // master/date family.
        assert!(
            try_partial_check_dispositions(
                &rows(vec![
                    compact_check_record(1, 10, 2, 9),
                    compact_schema_posting(2, 10, 8, 0xbf),
                    compact_schema_posting(3, 10, 7, 0x3f)
                ]),
                &schema,
                &accounts,
                &Default::default()
            )
            .is_err()
        );
        let mut wrong_date = compact_check_record(1, 10, 2, 7);
        wrong_date.partial.prefix_values[3].value = Value::Date(SaDate {
            raw_minutes: 194_518_080,
        });
        assert!(
            try_partial_check_dispositions(
                &rows(vec![
                    wrong_date,
                    compact_schema_posting(2, 10, 8, 0xbf),
                    compact_schema_posting(3, 10, 7, 0x3f)
                ]),
                &schema,
                &accounts,
                &Default::default()
            )
            .is_err()
        );
        assert!(
            try_partial_check_dispositions(
                &rows(vec![
                    compact_check_record(1, 10, 2, 7),
                    compact_schema_posting(2, 10, 8, 0xbf),
                    compact_schema_posting(3, 11, 7, 0x3f)
                ]),
                &schema,
                &accounts,
                &Default::default()
            )
            .is_err()
        );
    }

    #[test]
    fn schema_check_companion_requires_distinct_complete_zero_family() {
        let schema = deposit_schema();
        let accounts = BTreeMap::from([
            (7, AccountId::new("sample-equity").unwrap()),
            (8, AccountId::new("sample-cash").unwrap()),
        ]);
        let companion =
            check_companion_record(103, 100, crate::MATERIALIZED_CHECK_VOID_COMPANION_LEN);
        let first = schema_check_record(101, 100, 7, true);
        let second = schema_check_record(102, 100, 8, true);
        let rows = |records| Enterprise24PartialTableRows {
            policy: enterprise24_r21_partial_table_policy(Enterprise24AccountingTable::CheckLine)
                .unwrap(),
            records,
            coverage: Enterprise24PartialTableCoverage::default(),
        };
        let valid = rows(vec![companion.clone(), first.clone(), second.clone()]);
        let result =
            try_partial_check_dispositions(&valid, &schema, &accounts, &Default::default())
                .unwrap();
        assert_eq!(result.len(), 3);
        assert_eq!(
            result
                .iter()
                .filter(|item| matches!(item,
                    PostingDisposition::Excluded(excluded)
                        if excluded.reason() == PostingExclusionReason::CanonicalZeroAmount
                ))
                .count(),
            2
        );

        let mut duplicate_target = first.clone();
        duplicate_target.record_id = 104;
        let invalid_families = [
            vec![companion.clone(), first.clone()],
            vec![
                companion.clone(),
                first.clone(),
                second.clone(),
                schema_check_record(104, 100, 7, true),
            ],
            vec![companion.clone(), first.clone(), duplicate_target],
            vec![
                companion.clone(),
                first.clone(),
                second.clone(),
                check_companion_record(104, 100, crate::MATERIALIZED_CHECK_VOID_COMPANION_LEN),
            ],
            vec![
                companion.clone(),
                first.clone(),
                schema_check_record(103, 100, 8, true),
            ],
            vec![
                companion.clone(),
                first.clone(),
                schema_check_record(102, 100, 8, false),
            ],
            vec![companion, first, schema_check_record(102, 100, 99, true)],
        ];
        for records in invalid_families {
            assert!(
                try_partial_check_dispositions(
                    &rows(records),
                    &schema,
                    &accounts,
                    &Default::default()
                )
                .is_err()
            );
        }
    }

    fn bridged_check_zero(target: u32, master: u32, account: u32) -> Enterprise24PartialRecord {
        let mut record = check_record(target, master, account, [0, 0x81]);
        record.bytes.resize(188, 0);
        record.bytes[..2].copy_from_slice(&188_u16.to_le_bytes());
        record.bytes[24..28].copy_from_slice(&194_516_640_u32.to_le_bytes());
        record.partial = schema_check_record(target, master, i64::from(account), true).partial;
        record.partial.declared_size = record.bytes.len();
        record
    }

    #[test]
    fn check_zero_prefix_bridge_reaches_all_family_and_normalization_gates() {
        let schema = deposit_schema();
        let accounts = BTreeMap::from([
            (7, AccountId::new("sample-account-a").unwrap()),
            (8, AccountId::new("sample-account-b").unwrap()),
        ]);
        let first = bridged_check_zero(101, 100, 7);
        assert!(matches!(
            MaterializedCheckPostingRow::parse(&first.bytes),
            Err(crate::MaterializedCheckPostingRowError::UnattestedAmountEnvelope { .. })
        ));
        let rows = Enterprise24PartialTableRows {
            policy: enterprise24_r21_partial_table_policy(Enterprise24AccountingTable::CheckLine)
                .unwrap(),
            records: vec![
                check_companion_record(103, 100, crate::MATERIALIZED_CHECK_VOID_COMPANION_LONG_LEN),
                first.clone(),
                bridged_check_zero(102, 100, 8),
            ],
            coverage: Enterprise24PartialTableCoverage::default(),
        };
        let selected =
            try_materialized_check_dispositions(&rows, &schema, &accounts, &Default::default())
                .unwrap();
        assert_eq!(selected.len(), 3);
        assert_eq!(
            selected
                .iter()
                .filter(|item| matches!(item,
                    PostingDisposition::Excluded(excluded)
                        if excluded.reason() == PostingExclusionReason::CanonicalZeroAmount
                ))
                .count(),
            2
        );

        let mut unknown_account = rows.clone();
        unknown_account.records[1] = bridged_check_zero(101, 100, 99);
        assert!(
            try_materialized_check_dispositions(
                &unknown_account,
                &schema,
                &accounts,
                &Default::default()
            )
            .is_err()
        );

        let mut mismatched_target = first.clone();
        mismatched_target.bytes[12..16].copy_from_slice(&199_u32.to_le_bytes());
        let mut mismatched_date = first.clone();
        mismatched_date.bytes[24..28].copy_from_slice(&194_518_080_u32.to_le_bytes());
        let mut invalid_flags = first.clone();
        invalid_flags.bytes[2] = 0x40;
        let mut invalid_source = first.clone();
        invalid_source.bytes[30..38].fill(0);
        let mut malformed_length = first.clone();
        malformed_length.bytes[..2].copy_from_slice(&189_u16.to_le_bytes());
        let mut schema_nonzero = first.clone();
        schema_nonzero.partial.prefix_values[4].value =
            Value::EnterpriseNumeric(EnterpriseNumericToken {
                marker: 0xbf,
                digits: vec![1],
            });
        let mut schema_missing_account = first.clone();
        schema_missing_account.partial.prefix_values[2].value = Value::Null;
        let mut schema_bad_date = first;
        schema_bad_date.partial.prefix_values[3].value = Value::Date(SaDate { raw_minutes: 1 });
        for invalid in [
            mismatched_target,
            mismatched_date,
            invalid_flags,
            invalid_source,
            malformed_length,
            schema_nonzero,
            schema_missing_account,
            schema_bad_date,
        ] {
            assert!(adapt_check_observation(&invalid, &schema).is_err());
        }
    }

    #[test]
    fn neutral_bill_payment_rows_keep_logical_identity_and_mixed_master_guards() {
        let schema = deposit_schema();
        let first = schema_check_record(101, 100, 7, true);
        let second = schema_check_record(102, 100, 8, true);
        let table = Enterprise24AccountingTable::BillPaymentCheckLine;
        assert!(
            validate_partial_zero_families(
                table,
                &[first.clone(), second],
                &schema,
                &BTreeSet::new()
            )
            .is_ok()
        );
        let mut duplicate_target = first.clone();
        duplicate_target.record_id = 104;
        assert!(
            validate_partial_zero_families(
                table,
                &[first.clone(), duplicate_target],
                &schema,
                &BTreeSet::new()
            )
            .is_err()
        );
        assert!(
            validate_partial_zero_families(
                table,
                &[first, schema_check_record(102, 100, 8, false)],
                &schema,
                &BTreeSet::new()
            )
            .is_err()
        );
    }

    #[test]
    fn neutral_zero_account_join_rejects_missing_and_truncated_aliases() {
        let accounts = BTreeMap::from([(7, AccountId::new("sample-account").unwrap())]);
        let record = schema_check_record(101, 100, 7, true);
        for account_id in [99_u64, u64::from(u32::MAX) + 8] {
            let adaptation = EnterprisePostingAdaptation::Excluded(
                EnterprisePostingExclusion::CanonicalZeroAmount {
                    target_id: 101,
                    transaction_id: 100,
                    account_id,
                    transaction_date: 1,
                    transaction_type: crate::EnterprisePostingTransactionType::Check,
                },
            );
            assert!(matches!(
                normalized_disposition(
                    Enterprise24AccountingTable::CheckLine,
                    &record,
                    adaptation,
                    &accounts,
                    "sample-decoder"
                ),
                Err(NormalizationFailure::MissingAccountIdentity)
            ));
        }
    }

    #[test]
    fn canonical_zero_report_metadata_requires_a_supported_line_and_account() {
        use crate::EnterprisePostingTransactionType as Kind;
        let accounts = BTreeMap::from([(7, AccountId::new("sample-account").unwrap())]);
        let record = schema_check_record(101, 100, 7, true);
        for (table, kind) in [
            (Enterprise24AccountingTable::BillLine, Kind::Bill),
            (Enterprise24AccountingTable::BillLine, Kind::VendorCredit),
            (
                Enterprise24AccountingTable::BillPaymentCheckLine,
                Kind::BillPaymentCheck,
            ),
            (Enterprise24AccountingTable::CheckLine, Kind::Check),
            (Enterprise24AccountingTable::DepositLine, Kind::Deposit),
        ] {
            let adaptation = EnterprisePostingAdaptation::Excluded(
                EnterprisePostingExclusion::CanonicalZeroAmount {
                    target_id: 101,
                    transaction_id: 100,
                    account_id: 7,
                    transaction_date: 155_000,
                    transaction_type: kind,
                },
            );
            let disposition =
                normalized_disposition(table, &record, adaptation, &accounts, "sample-decoder")
                    .unwrap();
            let PostingDisposition::Excluded(exclusion) = disposition else {
                panic!("zero activity became a financial posting")
            };
            let activity = exclusion.zero_activity().unwrap();
            assert_eq!(activity.transaction_id.as_str(), "enterprise24-txn-100");
            assert_eq!(
                activity.id.as_str(),
                format!("enterprise24-line-{}-101", table.id())
            );
            assert_eq!(activity.account_id.as_str(), "sample-account");
            assert_eq!(activity.date, 155_000);
            assert_eq!(
                activity.transaction_type.as_deref(),
                Some(kind.source_label())
            );
            assert_eq!(activity.current_state, CurrentState::Current);
            assert_eq!(activity.provenance, *exclusion.provenance());
        }
        for exclusion in [
            EnterprisePostingExclusion::NoPost {
                target_id: 101,
                transaction_id: 100,
            },
            EnterprisePostingExclusion::MemorizedTransaction {
                target_id: 101,
                transaction_id: 100,
            },
            EnterprisePostingExclusion::SourceOrLink {
                target_id: 101,
                transaction_id: 100,
            },
            EnterprisePostingExclusion::CanonicalZeroVoided {
                target_id: 101,
                transaction_id: 100,
            },
        ] {
            let disposition = normalized_disposition(
                Enterprise24AccountingTable::BillLine,
                &record,
                EnterprisePostingAdaptation::Excluded(exclusion),
                &accounts,
                "sample-decoder",
            )
            .unwrap();
            let PostingDisposition::Excluded(exclusion) = disposition else {
                panic!()
            };
            assert!(exclusion.zero_activity().is_none());
        }
    }

    #[test]
    fn journal_metadata_follows_individual_financial_and_zero_lines() {
        use crate::materialized_general_journal_posting::synthetic_journal_detail_line;

        let date = crate::MaterializedPostingDate::from_ymd(2003, 4, 5).unwrap();
        let metadata = PostingMetadata {
            names: crate::journal_names::synthetic_vendor_index(7, "Sample supplier"),
            ..Default::default()
        };
        let accounts = BTreeMap::from([(11, AccountId::new("sample-account").unwrap())]);
        let inputs = [
            (101, "Debit description", Some(7), &[1, 0xbf, 7][..]),
            (102, "Credit description", None, &[1, 0x3f, 7][..]),
            (103, "Zero description", Some(7), &[0, 0x81][..]),
        ];
        let records = inputs.map(|(id, memo, vendor, amount)| {
            synthetic_journal_detail_line(
                id,
                100,
                11,
                date.raw_bits(),
                Some(b"0-A5"),
                Some(memo.as_bytes()),
                vendor,
                amount,
            )
        });
        let carriers =
            classify_materialized_general_journal_rows_with_header_witnesses(&records, &[])
                .unwrap();
        let mut diagnostics = Enterprise24AccountingCoverageDiagnostics::default();
        for ((bytes, carrier), (id, expected_memo, vendor, amount)) in
            records.into_iter().zip(carriers).zip(inputs)
        {
            let record = Enterprise24PartialRecord {
                raw_page_number: 2,
                record_id: id as u16,
                bytes,
                partial: partial(1),
            };
            let disposition = normalized_general_journal_disposition(
                &carrier,
                &record,
                &accounts,
                "sample-decoder",
                &metadata,
                &mut diagnostics,
            )
            .unwrap();
            let (document, name, memo) = match &disposition {
                PostingDisposition::Posting(row) => {
                    assert_ne!(amount, &[0, 0x81]);
                    (&row.document_number, &row.name, &row.memo)
                }
                PostingDisposition::Excluded(exclusion) => {
                    assert_eq!(amount, &[0, 0x81]);
                    let row = exclusion.zero_activity().unwrap();
                    (&row.document_number, &row.name, &row.memo)
                }
            };
            assert_eq!(document.as_deref(), Some("0-A5"));
            assert_eq!(name.as_deref(), vendor.map(|_| "Sample supplier"));
            assert_eq!(memo.as_deref(), Some(expected_memo));
        }
        assert_eq!(diagnostics.journal_details_unavailable, 0);
        assert_eq!(diagnostics.journal_names_unresolved, 0);
    }

    #[test]
    fn journal_text_uses_its_own_header_only_for_absent_line_fields() {
        use crate::materialized_general_journal_posting::synthetic_journal_detail_line;

        let date = crate::MaterializedPostingDate::from_ymd(2003, 4, 5).unwrap();
        let metadata = PostingMetadata {
            headers: crate::journal_documents::synthetic_header_text(
                100,
                date.raw_bits(),
                Some("HEAD-02"),
                Some("Header description"),
            ),
            ..Default::default()
        };
        let accounts = BTreeMap::from([(11, AccountId::new("sample-account").unwrap())]);
        for (master, stored, stored_memo, expected, expected_memo, unavailable) in [
            (
                100,
                Some(&b"L-01"[..]),
                Some(&b"Own memo"[..]),
                Some("L-01"),
                Some("Own memo"),
                0,
            ),
            (100, Some(&b""[..]), Some(&b""[..]), Some(""), Some(""), 0),
            (
                100,
                None,
                None,
                Some("HEAD-02"),
                Some("Header description"),
                0,
            ),
            (101, None, None, None, None, 1),
            (
                100,
                Some(&b"\x81"[..]),
                Some(&b"Own memo"[..]),
                None,
                Some("Own memo"),
                1,
            ),
            (100, None, Some(&b"\x81"[..]), Some("HEAD-02"), None, 1),
        ] {
            let record = Enterprise24PartialRecord {
                raw_page_number: 2,
                record_id: 1,
                bytes: synthetic_journal_detail_line(
                    102,
                    master,
                    11,
                    date.raw_bits(),
                    stored,
                    stored_memo,
                    Some(9),
                    &[0, 0x81],
                ),
                partial: partial(1),
            };
            let mut line = normalized_disposition(
                Enterprise24AccountingTable::GeneralJournalLine,
                &record,
                EnterprisePostingAdaptation::Excluded(
                    EnterprisePostingExclusion::CanonicalZeroAmount {
                        target_id: 102,
                        transaction_id: master.into(),
                        account_id: 11,
                        transaction_date: date.accounting_date(),
                        transaction_type: crate::EnterprisePostingTransactionType::GeneralJournal,
                    },
                ),
                &accounts,
                "sample-decoder",
            )
            .unwrap();
            let mut diagnostics = Enterprise24AccountingCoverageDiagnostics::default();
            enrich_journal_disposition(&mut line, &record.bytes, &metadata, &mut diagnostics);
            let PostingDisposition::Excluded(exclusion) = line else {
                panic!("expected a zero line")
            };
            let row = exclusion.zero_activity().unwrap();
            assert_eq!(row.document_number.as_deref(), expected);
            assert_eq!(row.memo.as_deref(), expected_memo);
            assert!(row.name.is_none());
            assert_eq!(diagnostics.journal_names_unresolved, 1);
            assert_eq!(diagnostics.journal_details_unavailable, unavailable);
        }
    }

    #[test]
    fn general_journal_zero_activity_uses_pipeline_normalization_and_lifecycle() {
        let date = crate::MaterializedPostingDate::from_ymd(2001, 1, 2).unwrap();
        let day = date.accounting_date();
        let chart = vec![
            Account::new(
                AccountId::new("sample-asset").unwrap(),
                "SAMPLE Asset",
                AccountType::Asset,
                true,
            )
            .unwrap(),
            Account::new(
                AccountId::new("sample-equity").unwrap(),
                "SAMPLE Equity",
                AccountType::Equity,
                true,
            )
            .unwrap(),
        ];
        let identities = BTreeMap::from([(7, chart[0].id.clone()), (8, chart[1].id.clone())]);
        let baseline = Ledger::new(chart.clone(), [], crate::LedgerCompleteness::Complete).unwrap();
        let default_gl = baseline.general_ledger_as_of(day).unwrap();
        let default_tb = baseline
            .trial_balance_as_of(day, crate::TrialBalanceOptions::default())
            .unwrap();

        for lifecycle in [[0, 0], [1, 0], [0, 1]] {
            let mut records = Vec::new();
            for (slot, (target, account)) in [(101_u32, 7_u32), (102, 8)].into_iter().enumerate() {
                let mut bytes = vec![0_u8; 117];
                bytes[..2].copy_from_slice(&117_u16.to_le_bytes());
                bytes[2] = crate::MATERIALIZED_GENERAL_JOURNAL_FLAGS;
                bytes[3] = crate::MATERIALIZED_GENERAL_JOURNAL_ROW_KIND;
                bytes[4..7].copy_from_slice(&[0xe0, 0x93, 0xff]);
                bytes[0x0b..0x0f].copy_from_slice(&target.to_le_bytes());
                bytes[0x0f..0x13].copy_from_slice(&100_u32.to_le_bytes());
                bytes[0x13..0x17].copy_from_slice(&account.to_le_bytes());
                bytes[0x17..0x1b].copy_from_slice(&date.raw_bits().to_le_bytes());
                bytes[0x1b..0x1d].copy_from_slice(&9_u16.to_le_bytes());
                if slot == 0 {
                    bytes[0x1d..0x21].copy_from_slice(&102_u32.to_le_bytes());
                }
                bytes[49..51].copy_from_slice(&lifecycle);
                bytes[99..101].copy_from_slice(&[0, 0x81]);
                bytes[106..108].copy_from_slice(&[0, 0x81]);
                records.push(Enterprise24PartialRecord {
                    raw_page_number: 17,
                    record_id: slot as u16,
                    partial: partial(1),
                    bytes,
                });
            }
            let rows = records
                .iter()
                .map(|record| record.bytes.clone())
                .collect::<Vec<_>>();
            let carriers =
                classify_materialized_general_journal_rows_with_header_witnesses(&rows, &[])
                    .unwrap();
            assert_eq!(carriers.len(), 2);
            let dispositions = records
                .iter()
                .zip(&carriers)
                .map(|(record, carrier)| {
                    normalized_general_journal_disposition(
                        carrier,
                        record,
                        &identities,
                        "sample-journal-decoder",
                        &PostingMetadata::default(),
                        &mut Enterprise24AccountingCoverageDiagnostics::default(),
                    )
                    .unwrap()
                })
                .collect::<Vec<_>>();
            for disposition in &dispositions {
                let PostingDisposition::Excluded(exclusion) = disposition else {
                    panic!("zero journal row became a monetary posting");
                };
                assert_eq!(exclusion.zero_activity().is_some(), lifecycle == [0, 0]);
            }
            let snapshot = SourceSnapshotId::new("synthetic-journal-snapshot").unwrap();
            let decoded_accounts = DecodedAccounts::new(
                snapshot.clone(),
                DecoderIdentity::new("sample-account-decoder").unwrap(),
                chart.clone(),
                CompleteCoverage::new(2, 2).unwrap(),
            )
            .unwrap();
            let decoded_postings = DecodedPostings::new(
                snapshot,
                DecoderIdentity::new("sample-journal-decoder").unwrap(),
                dispositions,
                CompleteCoverage::new(2, 2).unwrap(),
            )
            .unwrap();
            let ledger = LedgerAdapter::build(decoded_accounts, decoded_postings).unwrap();
            assert_eq!(ledger.general_ledger_as_of(day).unwrap(), default_gl);
            assert_eq!(
                ledger
                    .trial_balance_as_of(day, crate::TrialBalanceOptions::default())
                    .unwrap(),
                default_tb
            );
            let (gl, activity) = ledger.general_ledger_with_zero_activity_as_of(day).unwrap();
            assert_eq!(gl, default_gl);
            if lifecycle != [0, 0] {
                assert!(activity.is_empty());
                continue;
            }
            assert_eq!(activity.len(), 2);
            for (entry, (target, account, slot)) in activity
                .iter()
                .zip([(101, "sample-asset", 0), (102, "sample-equity", 1)])
            {
                assert_eq!(entry.account.id.as_str(), account);
                assert_eq!(entry.activity.account_id, entry.account.id);
                assert_eq!(
                    entry.activity.transaction_id.as_str(),
                    "enterprise24-txn-100"
                );
                assert_eq!(
                    entry.activity.id.as_str(),
                    format!("enterprise24-line-3078-{target}")
                );
                assert_eq!(entry.activity.date, day);
                assert_eq!(
                    entry.activity.transaction_type.as_deref(),
                    Some("General Journal")
                );
                assert_eq!(entry.activity.current_state, CurrentState::Current);
                assert_eq!(
                    entry.activity.provenance.source_row,
                    format!("enterprise24:3078:17:{slot}")
                );
                assert_eq!(entry.activity.provenance.page_number, Some(17));
                assert_eq!(entry.activity.provenance.slot_number, Some(slot));
                assert_eq!(entry.activity.provenance.decoder, "sample-journal-decoder");
            }
            assert!(ledger.zero_activity_as_of(day - 1).unwrap().is_empty());
        }
    }

    fn bill_family_record(target: u32, account: u32, amount: &[u8]) -> Enterprise24PartialRecord {
        let mut bytes = vec![0_u8; 64];
        bytes[..2].copy_from_slice(&64_u16.to_le_bytes());
        bytes[2] = 0x40;
        bytes[3] = 0x02;
        bytes[4] = 0xe4;
        bytes[12..16].copy_from_slice(&target.to_le_bytes());
        bytes[16..20].copy_from_slice(&100_u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&account.to_le_bytes());
        bytes[24..28].copy_from_slice(&194_516_640_u32.to_le_bytes());
        bytes[28..30].copy_from_slice(&9_u16.to_le_bytes());
        bytes[56 - amount.len()..56].copy_from_slice(amount);
        bytes[59..].copy_from_slice(&[0, 0, 0, 0, 0x81]);
        Enterprise24PartialRecord {
            raw_page_number: 1,
            record_id: target as u16,
            bytes,
            partial: partial(1),
        }
    }

    #[test]
    fn bill_neutral_split_requires_complete_distinct_balanced_family() {
        let zero = bill_family_record(101, 7, &[0, 0x81]);
        let debit = bill_family_record(102, 8, &[1, 0xbf, 1]);
        let credit = bill_family_record(103, 9, &[1, 0x3f, 1]);
        assert!(
            validate_materialized_bill_zero_families(&[
                zero.clone(),
                debit.clone(),
                credit.clone()
            ])
            .is_ok()
        );
        assert!(
            validate_materialized_bill_zero_families(&[
                zero.clone(),
                bill_family_record(104, 8, &[0, 0x81]),
                bill_family_record(105, 8, &[0, 0x81]),
                debit.clone(),
                credit.clone(),
            ])
            .is_ok()
        );
        assert!(
            validate_materialized_bill_zero_families(&[
                zero.clone(),
                bill_family_record(102, 7, &[1, 0xbf, 1]),
                credit.clone(),
            ])
            .is_ok()
        );

        let mut different_date = credit.clone();
        different_date.bytes[24..28].copy_from_slice(&194_518_080_u32.to_le_bytes());
        let mut different_view = credit.clone();
        different_view.bytes[28..30].copy_from_slice(&12_u16.to_le_bytes());
        let mut malformed_date = zero.clone();
        malformed_date.bytes[24..28].copy_from_slice(&1_u32.to_le_bytes());
        for records in [
            vec![zero.clone(), debit.clone()],
            vec![zero.clone(), debit.clone(), different_date],
            vec![zero.clone(), debit.clone(), different_view],
            vec![malformed_date, debit.clone(), credit.clone()],
            vec![zero.clone(), zero.clone(), debit.clone(), credit.clone()],
            vec![zero, debit, bill_family_record(102, 9, &[1, 0x3f, 1])],
        ] {
            assert!(validate_materialized_bill_zero_families(&records).is_err());
        }
    }

    fn bill_carrier_schema() -> RowSchema {
        let names = [
            "target_id",
            "transaction_id",
            "account_id",
            "transaction_date",
            "transaction_view_type",
            "next_target_id",
            "sibling_account_id",
            "amount_amt",
            "is_source_bool",
            "is_no_post_bool",
            "is_memorized_transaction_bool",
            "is_split_bool",
            "is_arap_bool",
        ];
        RowSchema::new(
            names
                .into_iter()
                .enumerate()
                .map(|(index, name)| {
                    ColumnDef::new((index + 1) as u32, name, ColumnType::Integer, 4, true)
                })
                .collect(),
        )
    }

    fn bill_carrier_partial(
        target: u32,
        master: u32,
        account: Option<u32>,
        next: Option<u32>,
        sibling: Option<u32>,
        amount: Value,
    ) -> PartialDecodedRow {
        let values = [
            Value::Integer(i64::from(target)),
            Value::Integer(i64::from(master)),
            account.map_or(Value::Null, |value| Value::Integer(i64::from(value))),
            Value::Integer(77),
            Value::Integer(9),
            next.map_or(Value::Null, |value| Value::Integer(i64::from(value))),
            sibling.map_or(Value::Null, |value| Value::Integer(i64::from(value))),
            amount,
        ];
        PartialDecodedRow {
            declared_size: 1,
            flags: 0,
            through_ordinal: 13,
            prefix_values: values
                .into_iter()
                .enumerate()
                .map(|(index, value)| PartialRowValue {
                    column_index: index,
                    column_id: (index + 1) as u32,
                    value,
                })
                .collect(),
            boolean_values: [false, false, false, true, true]
                .into_iter()
                .enumerate()
                .map(|(offset, value)| PartialRowValue {
                    column_index: offset + 8,
                    column_id: (offset + 9) as u32,
                    value: Value::Boolean(value),
                })
                .collect(),
            opaque_middle_len: 0,
        }
    }

    #[test]
    fn bill_kind64_carrier_requires_full_schema_and_complete_nonposting_relation() {
        let schema = bill_carrier_schema();
        let amounts: [&[u8]; 5] = [
            &[1, 0xbf, 1],
            &[1, 0xbf, 1],
            &[1, 0xbf, 1],
            &[1, 0x3f, 1],
            &[1, 0x3f, 2],
        ];
        let accounts = [7, 8, 7, 8, 7];
        let records = amounts
            .into_iter()
            .zip(accounts)
            .enumerate()
            .map(|(index, (amount, account))| {
                let target = 101 + index as u32;
                let mut record = bill_family_record(target, account, amount);
                record.partial =
                    bill_carrier_partial(target, 100, Some(account), None, None, Value::Integer(1));
                record
            })
            .collect::<Vec<_>>();
        let carrier = Enterprise24PartialRecordCandidate {
            bytes: vec![0; 16],
            partial: bill_carrier_partial(200, 100, None, Some(101), Some(8), Value::Null),
        };
        let mut carrier = carrier;
        carrier.bytes[..2].copy_from_slice(&16_u16.to_le_bytes());
        carrier.bytes[2..5].copy_from_slice(&[0x40, 0x02, 0x64]);
        let headers = BTreeSet::from([100]);
        assert!(is_attested_bill_nonposting_carrier(
            &carrier,
            &records,
            &schema,
            &headers,
            std::slice::from_ref(&carrier)
        ));
        let mut present_amount = carrier.clone();
        present_amount.partial.prefix_values[7].value = Value::Integer(1);
        assert!(!is_attested_bill_nonposting_carrier(
            &present_amount,
            &records,
            &schema,
            &headers,
            std::slice::from_ref(&present_amount)
        ));
        let mut wrong_sibling = carrier.clone();
        wrong_sibling.partial.prefix_values[6].value = Value::Integer(99);
        assert!(!is_attested_bill_nonposting_carrier(
            &wrong_sibling,
            &records,
            &schema,
            &headers,
            std::slice::from_ref(&wrong_sibling)
        ));
        let mut incomplete = records.clone();
        incomplete.pop();
        assert!(!is_attested_bill_nonposting_carrier(
            &carrier,
            &incomplete,
            &schema,
            &headers,
            std::slice::from_ref(&carrier)
        ));
        let mut wrong_view = records.clone();
        wrong_view[4].partial.prefix_values[4].value = Value::Integer(12);
        assert!(!is_attested_bill_nonposting_carrier(
            &carrier,
            &wrong_view,
            &schema,
            &headers,
            std::slice::from_ref(&carrier)
        ));
    }

    #[test]
    fn bill_kind64_accepts_a_balanced_family_without_fixed_line_or_account_counts() {
        let schema = bill_carrier_schema();
        let amounts: [&[u8]; 3] = [&[1, 0xbf, 1], &[1, 0xbf, 1], &[1, 0x3f, 2]];
        let records = amounts
            .into_iter()
            .enumerate()
            .map(|(i, amount)| {
                let target = 101 + i as u32;
                let account = 7 + i as u32;
                let mut record = bill_family_record(target, account, amount);
                record.partial =
                    bill_carrier_partial(target, 100, Some(account), None, None, Value::Integer(1));
                record
            })
            .collect::<Vec<_>>();
        let mut bytes = vec![0; 16];
        bytes[..2].copy_from_slice(&16_u16.to_le_bytes());
        bytes[2..5].copy_from_slice(&[0x40, 0x02, 0x64]);
        let carrier = Enterprise24PartialRecordCandidate {
            bytes,
            partial: bill_carrier_partial(200, 100, None, Some(101), Some(7), Value::Null),
        };
        assert!(is_attested_bill_nonposting_carrier(
            &carrier,
            &records,
            &schema,
            &BTreeSet::from([100]),
            std::slice::from_ref(&carrier)
        ));
    }

    #[test]
    fn bill_link_chain_requires_unique_acyclic_links_to_the_same_balanced_master() {
        let schema = bill_carrier_schema();
        let headers = BTreeSet::from([100]);
        let records = [&[1, 0xbf, 1][..], &[1, 0xbf, 1][..], &[1, 0x3f, 2][..]]
            .into_iter()
            .enumerate()
            .map(|(i, amount)| {
                let target = 101 + i as u32;
                let account = 7 + i as u32;
                let mut row = bill_family_record(target, account, amount);
                row.partial =
                    bill_carrier_partial(target, 100, Some(account), None, None, Value::Integer(1));
                row
            })
            .collect::<Vec<_>>();
        let carriers = [(200, 201), (201, 202), (202, 101)]
            .into_iter()
            .map(|(target, next)| {
                let mut bytes = vec![0; 16];
                bytes[..2].copy_from_slice(&16_u16.to_le_bytes());
                bytes[2..5].copy_from_slice(&[0x40, 0x02, 0x64]);
                Enterprise24PartialRecordCandidate {
                    bytes,
                    partial: bill_carrier_partial(
                        target,
                        100,
                        None,
                        Some(next),
                        Some(7),
                        Value::Null,
                    ),
                }
            })
            .collect::<Vec<_>>();
        for carrier in &carriers {
            assert!(is_attested_bill_nonposting_carrier(
                carrier, &records, &schema, &headers, &carriers
            ));
        }
        // A valid end row alone cannot bless an invalid intermediate carrier.
        for (index, value) in [
            (1, Value::Integer(999)), // different master
            (2, Value::Integer(7)),   // monetary account on a link carrier
            (3, Value::Integer(78)),  // different date
            (4, Value::Integer(12)),  // different view
            (5, Value::Integer(999)), // dangling next target
            (5, Value::Integer(200)), // cycle back to the start
            (6, Value::Integer(99)),  // sibling absent from monetary family
            (7, Value::Integer(1)),   // link must have a SQL-null amount
        ] {
            let mut invalid = carriers.clone();
            invalid[1].partial.prefix_values[index].value = value;
            assert!(!is_attested_bill_nonposting_carrier(
                &invalid[0],
                &records,
                &schema,
                &headers,
                &invalid
            ));
        }
        for index in 0..5 {
            let mut invalid = carriers.clone();
            let Value::Boolean(flag) = &mut invalid[1].partial.boolean_values[index].value else {
                panic!()
            };
            *flag = !*flag;
            assert!(!is_attested_bill_nonposting_carrier(
                &invalid[0],
                &records,
                &schema,
                &headers,
                &invalid
            ));
        }
        let mut duplicate = carriers.clone();
        duplicate.push(carriers[1].clone());
        assert!(!is_attested_bill_nonposting_carrier(
            &carriers[0],
            &records,
            &schema,
            &headers,
            &duplicate
        ));
        assert!(!is_attested_bill_nonposting_carrier(
            &carriers[0],
            &records,
            &schema,
            &BTreeSet::new(),
            &carriers
        ));
        assert!(!is_attested_bill_nonposting_carrier(
            &carriers[0],
            &records[..2],
            &schema,
            &headers,
            &carriers
        ));
        let mut duplicate_posting = records.clone();
        duplicate_posting.push(records[0].clone());
        assert!(!is_attested_bill_nonposting_carrier(
            &carriers[0],
            &duplicate_posting,
            &schema,
            &headers,
            &carriers
        ));
    }

    #[test]
    fn bill_zero_terminal_requires_the_complete_reciprocal_source_split_chain() {
        let schema = bill_carrier_schema();
        let headers = BTreeSet::from([100]);
        let mut source = bill_family_record(101, 7, &[0, 0x81]);
        source.partial =
            bill_carrier_partial(101, 100, Some(7), Some(102), Some(8), Value::Integer(0));
        source.partial.boolean_values[0].value = Value::Boolean(true);
        let mut split = bill_family_record(102, 8, &[0, 0x81]);
        split.partial =
            bill_carrier_partial(102, 100, Some(8), Some(200), Some(7), Value::Integer(0));
        let records = vec![source, split];
        let mut bytes = vec![0; 16];
        bytes[..2].copy_from_slice(&16_u16.to_le_bytes());
        bytes[2..5].copy_from_slice(&[0x40, 0x02, 0x64]);
        let carrier = Enterprise24PartialRecordCandidate {
            bytes,
            partial: bill_carrier_partial(200, 100, None, None, Some(7), Value::Null),
        };
        let accepts = |candidate: &Enterprise24PartialRecordCandidate,
                       family: &[Enterprise24PartialRecord]| {
            is_attested_bill_nonposting_carrier(
                candidate,
                family,
                &schema,
                &headers,
                std::slice::from_ref(candidate),
            )
        };
        assert!(accepts(&carrier, &records));
        assert!(accepts(&carrier, &[records[1].clone(), records[0].clone()]));
        let mut zero_amount = carrier.clone();
        zero_amount.partial.prefix_values[7].value =
            Value::EnterpriseNumeric(opensqlany::EnterpriseNumericToken {
                marker: 0x81,
                digits: Vec::new(),
            });
        assert!(accepts(&zero_amount, &records));
        for (index, value) in [
            (0, Value::Integer(101)),
            (1, Value::Integer(999)),
            (2, Value::Integer(7)),
            (3, Value::Integer(78)),
            (4, Value::Integer(12)),
            (5, Value::Integer(101)),
            (6, Value::Integer(8)),
            (7, Value::Integer(0)),
            (
                7,
                Value::EnterpriseNumeric(opensqlany::EnterpriseNumericToken {
                    marker: 0x80,
                    digits: Vec::new(),
                }),
            ),
            (
                7,
                Value::EnterpriseNumeric(opensqlany::EnterpriseNumericToken {
                    marker: 0x81,
                    digits: vec![1],
                }),
            ),
        ] {
            let mut invalid = carrier.clone();
            invalid.partial.prefix_values[index].value = value;
            assert!(!accepts(&invalid, &records));
        }
        for row in 0..3 {
            for flag in 0..5 {
                let mut invalid_carrier = carrier.clone();
                let mut invalid_records = records.clone();
                let partial = if row == 2 {
                    &mut invalid_carrier.partial
                } else {
                    &mut invalid_records[row].partial
                };
                let Value::Boolean(value) = &mut partial.boolean_values[flag].value else {
                    panic!()
                };
                *value = !*value;
                assert!(!accepts(&invalid_carrier, &invalid_records));
            }
        }
        for (row, column, value) in [
            (0, 5, Value::Integer(200)),
            (1, 5, Value::Integer(101)),
            (0, 6, Value::Integer(7)),
            (1, 6, Value::Integer(8)),
            (0, 1, Value::Integer(999)),
            (1, 3, Value::Integer(78)),
            (1, 4, Value::Integer(12)),
        ] {
            let mut invalid = records.clone();
            invalid[row].partial.prefix_values[column].value = value;
            assert!(!accepts(&carrier, &invalid));
        }
        assert!(!accepts(&carrier, &records[..1]));
        let mut extra = records.clone();
        extra.push(records[1].clone());
        assert!(!accepts(&carrier, &extra));
        for row in 0..2 {
            let mut invalid = records.clone();
            invalid[row].bytes =
                bill_family_record(101 + row as u32, 7 + row as u32, &[1, 0xbf, 1]).bytes;
            assert!(!accepts(&carrier, &invalid));
        }
        assert!(!is_attested_bill_nonposting_carrier(
            &carrier,
            &records,
            &schema,
            &BTreeSet::new(),
            std::slice::from_ref(&carrier),
        ));
        assert!(!is_attested_bill_nonposting_carrier(
            &carrier,
            &records,
            &schema,
            &headers,
            &[carrier.clone(), carrier.clone()],
        ));
        let mut another_terminal = carrier.clone();
        another_terminal.partial.prefix_values[0].value = Value::Integer(201);
        assert!(!is_attested_bill_nonposting_carrier(
            &carrier,
            &records,
            &schema,
            &headers,
            &[carrier.clone(), another_terminal],
        ));
    }

    #[test]
    fn bill_zero_terminal_collector_requires_consensus_framing_and_exact_family() {
        // Eight nullable-map bytes put the fixed posting identities at +12.
        // Unused nullable fields remain absent, while the accounting fields
        // and lifecycle flags are decoded from the generated physical bytes.
        let mut columns = vec![
            ColumnDef::new(1, "target_id", ColumnType::Integer, 4, false),
            ColumnDef::new(2, "transaction_id", ColumnType::Integer, 4, false),
            ColumnDef::new(3, "account_id", ColumnType::Integer, 4, true),
            ColumnDef::new(4, "transaction_date", ColumnType::Date, 4, true),
            ColumnDef::new(5, "transaction_view_type", ColumnType::SmallInt, 2, true),
            ColumnDef::new(6, "absent_a", ColumnType::Integer, 4, true),
            ColumnDef::new(7, "absent_b", ColumnType::Integer, 4, true),
            ColumnDef::new(8, "is_split_bool", ColumnType::Boolean, 1, true),
            ColumnDef::new(9, "absent_c", ColumnType::Integer, 4, true),
            ColumnDef::new(10, "absent_d", ColumnType::Integer, 4, true),
            ColumnDef::new(11, "next_target_id", ColumnType::Integer, 4, true),
            ColumnDef::new(12, "sibling_account_id", ColumnType::Integer, 4, true),
            ColumnDef::new(13, "amount_amt", ColumnType::Numeric, 20, true),
            ColumnDef::new(14, "is_source_bool", ColumnType::Boolean, 1, false),
            ColumnDef::new(15, "is_no_post_bool", ColumnType::Boolean, 1, false),
            ColumnDef::new(
                16,
                "is_memorized_transaction_bool",
                ColumnType::Boolean,
                1,
                false,
            ),
            ColumnDef::new(17, "is_arap_bool", ColumnType::Boolean, 1, false),
        ];
        columns
            .extend((18..=70).map(|id| {
                ColumnDef::new(id, format!("absent_{id}"), ColumnType::Integer, 4, true)
            }));
        let mut schema = RowSchema::new(columns);
        schema.boolean_tail = PREFIX_TWO_U8.boolean_tail;
        schema.numeric_layout = PREFIX_TWO_U8.numeric_layout;
        schema.enum_layout = PREFIX_TWO_U8.enum_layout;
        schema.variable_overflow_layout = PREFIX_TWO_U8.variable_overflow_layout;
        schema.variable_length_layout = PREFIX_TWO_U8.variable_length_layout;
        schema.null_bitmap_layout = PREFIX_TWO_U8.null_bitmap_layout;
        schema.null_bitmap_coverage = PREFIX_TWO_U8.null_bitmap_coverage;
        schema.row_prefix_layout = PREFIX_TWO_U8.row_prefix_layout;
        assert_eq!(schema.nullable_count(), 64);
        let make_row = |target: u32,
                        account: Option<u32>,
                        next: Option<u32>,
                        sibling: u32,
                        source: bool,
                        amount_present: bool| {
            let mut bytes = vec![0_u8; 64];
            bytes[..2].copy_from_slice(&64_u16.to_le_bytes());
            bytes[2..4].copy_from_slice(&[0x40, 0x02]);
            bytes[4] = if account.is_some() { 0xe4 } else { 0x64 };
            bytes[5] = 0x40
                | if next.is_some() { 0x80 } else { 0 }
                | if amount_present { 0x20 } else { 0 };
            let mut fields = Vec::new();
            fields.extend(target.to_le_bytes());
            fields.extend(100_u32.to_le_bytes());
            if let Some(account) = account {
                fields.extend(account.to_le_bytes());
            }
            fields.extend(194_516_640_u32.to_le_bytes());
            fields.extend(9_u16.to_le_bytes());
            fields.push(1); // is_split_bool
            if let Some(next) = next {
                fields.extend(next.to_le_bytes());
            }
            fields.extend(sibling.to_le_bytes());
            if amount_present {
                fields.extend([0, 0x81]);
            }
            fields.extend([u8::from(source), 0, 0, 1]);
            bytes[12..12 + fields.len()].copy_from_slice(&fields);
            bytes[54..56].copy_from_slice(&[0, 0x81]);
            bytes[59..64].copy_from_slice(&[0, 0, 0, 0, 0x81]);
            bytes
        };
        let source = make_row(101, Some(7), Some(102), 8, true, true);
        let split = make_row(102, Some(8), Some(200), 7, false, true);
        let terminal = make_row(200, None, None, 7, false, false);
        let table_id = Enterprise24AccountingTable::BillLine.id();
        let mut scan = EnterpriseTableScan {
            target_table_id: table_id,
            candidate_groups: vec![accounting_coverage_page(
                1,
                table_id,
                &[source.clone(), split.clone(), terminal.clone()],
            )],
            table_id_conflicts: Vec::new(),
            census: crate::EnterpriseTableScanCensus::default(),
        };
        let expectation = Enterprise24TableCoverageExpectation {
            logical_records: 3,
            table_pages: 1,
            external_table_pages: 0,
        };
        let collect = |scan: &EnterpriseTableScan| {
            collect_enterprise24_bill_table_rows_with_context(
                scan,
                &schema,
                &BTreeSet::from([100]),
                expectation,
            )
            .unwrap()
        };
        let result = collect(&scan);
        assert!(result.coverage.is_complete(), "{:?}", result.coverage);
        assert_eq!(result.coverage.logical_non_row_carriers, 1);
        assert_eq!(result.records.len(), 2);
        assert_eq!(result.records[0].bytes, source);
        assert_eq!(result.records[1].bytes, split);
        for row in &result.records {
            assert!(
                MaterializedBillPostingRow::parse(&row.bytes)
                    .unwrap()
                    .has_canonical_zero_amount()
            );
        }
        let mut broken_link = split.clone();
        broken_link[31..35].copy_from_slice(&201_u32.to_le_bytes());
        let invalid = accounting_coverage_page(
            1,
            table_id,
            &[source.clone(), broken_link, terminal.clone()],
        );
        scan.candidate_groups = vec![invalid];
        assert!(!collect(&scan).coverage.is_complete());
        // Both candidates have equal decoded values. Their carrier framing
        // differs in an otherwise opaque byte, so neither ordering may pass.
        let mut suspect = terminal.clone();
        suspect[2] = 0x41;
        let good =
            accounting_coverage_page(1, table_id, &[source.clone(), split.clone(), terminal]);
        let bad = accounting_coverage_page(1, table_id, &[source, split, suspect]);
        for (mut first, second) in [(good.clone(), bad.clone()), (bad, good)] {
            first.candidates.extend(second.candidates);
            scan.candidate_groups = vec![first];
            let result = collect(&scan);
            assert!(!result.coverage.is_complete());
            assert_eq!(result.coverage.logical_non_row_carriers, 0);
        }
    }

    #[test]
    fn bill_lifecycle_requires_explicit_consistent_flags_for_the_whole_master() {
        let schema = bill_carrier_schema();
        let mut records = vec![
            bill_family_record(101, 7, &[1, 0xbf, 1]),
            bill_family_record(102, 8, &[1, 0x3f, 1]),
        ];
        for (index, record) in records.iter_mut().enumerate() {
            record.partial = bill_carrier_partial(
                101 + index as u32,
                100,
                Some(7 + index as u32),
                None,
                None,
                Value::Integer(1),
            );
            record.partial.boolean_values[1].value = Value::Boolean(true);
        }
        assert_eq!(
            bill_lifecycle_states(&records, Some(&schema)).unwrap(),
            BTreeMap::from([(100, (true, false))])
        );
        records[1].partial.boolean_values[1].value = Value::Boolean(false);
        assert!(bill_lifecycle_states(&records, Some(&schema)).is_err());
        records[1].partial.boolean_values[1].value = Value::Boolean(true);
        records[1].partial.boolean_values.clear();
        assert!(bill_lifecycle_states(&records, Some(&schema)).is_err());
        assert!(bill_lifecycle_states(&records, None).is_err());
    }

    #[test]
    fn bill_long_chain_reuses_checked_paths_and_rejects_a_long_cycle() {
        let schema = bill_carrier_schema();
        let headers = BTreeSet::from([100]);
        let records = [&[1, 0xbf, 1][..], &[1, 0x3f, 1][..]]
            .into_iter()
            .enumerate()
            .map(|(i, amount)| {
                let target = 101 + i as u32;
                let account = 7 + i as u32;
                let mut row = bill_family_record(target, account, amount);
                row.partial =
                    bill_carrier_partial(target, 100, Some(account), None, None, Value::Integer(1));
                row
            })
            .collect::<Vec<_>>();
        let mut carriers = (200..4296)
            .map(|target| {
                let mut bytes = vec![0; 16];
                bytes[..2].copy_from_slice(&16_u16.to_le_bytes());
                bytes[2..5].copy_from_slice(&[0x40, 0x02, 0x64]);
                Enterprise24PartialRecordCandidate {
                    bytes,
                    partial: bill_carrier_partial(
                        target,
                        100,
                        None,
                        Some(if target == 4295 { 101 } else { target + 1 }),
                        Some(7),
                        Value::Null,
                    ),
                }
            })
            .collect::<Vec<_>>();
        assert_eq!(
            attested_bill_carrier_targets(&carriers, &records, &schema, &headers, &BTreeMap::new()),
            (200..4296).collect()
        );
        carriers.reverse();
        assert_eq!(
            attested_bill_carrier_targets(&carriers, &records, &schema, &headers, &BTreeMap::new())
                .len(),
            4096
        );
        carriers[0].partial.prefix_values[5].value = Value::Integer(200);
        assert!(
            attested_bill_carrier_targets(&carriers, &records, &schema, &headers, &BTreeMap::new())
                .is_empty()
        );
    }

    #[test]
    fn expected_empty_directory_slots_do_not_break_logical_table_coverage() {
        let coverage = Enterprise24PartialTableCoverage {
            table_id: 3039,
            candidate_page_groups: 2,
            expected_table_pages: Some(2),
            expected_logical_records: Some(5),
            resolved_records: 5,
            // The six empty slots are physical directory facts, not rows.
            missing_records: 6,
            ..Enterprise24PartialTableCoverage::default()
        };
        assert!(coverage.complete());
    }

    #[test]
    fn logical_coverage_includes_catalogued_external_table_pages() {
        let coverage = Enterprise24PartialTableCoverage {
            table_id: 3042,
            candidate_page_groups: 3,
            expected_table_pages: Some(2),
            expected_external_table_pages: Some(1),
            expected_logical_records: Some(7),
            resolved_records: 7,
            non_row_artifacts: 1,
            ..Enterprise24PartialTableCoverage::default()
        };
        assert!(coverage.complete());
    }

    #[test]
    fn forwarding_locators_decode_references_instead_of_matching_pointer_bytes() {
        let mut locator = vec![9, 0, 0x44, 17, 0, 0, 0, 2, 0];
        assert_eq!(forwarding_locator(&locator), Some((17, 2)));
        locator[3..7].copy_from_slice(&401_u32.to_le_bytes());
        locator[7..9].copy_from_slice(&12_u16.to_le_bytes());
        assert_eq!(forwarding_locator(&locator), Some((401, 12)));
        assert_eq!(
            consensus_forwarding_locator(&[locator.clone(), locator.clone()]),
            Some((401, 12))
        );
        let mut divergent = locator.clone();
        divergent[7] += 1;
        assert_eq!(
            consensus_forwarding_locator(&[locator.clone(), divergent]),
            None
        );
        for (offset, value) in [(0, 8), (1, 1), (2, 0x40)] {
            let mut altered = locator.clone();
            altered[offset] = value;
            assert_eq!(forwarding_locator(&altered), None);
        }
        assert_eq!(forwarding_locator(&locator[..8]), None);
        locator.push(0);
        assert_eq!(forwarding_locator(&locator), None);
    }

    #[test]
    fn forwarding_aliases_require_unique_retained_monetary_destinations() {
        let mut debit = bill_family_record(101, 7, &[1, 0xbf, 1]);
        debit.raw_page_number = 17;
        debit.record_id = 2;
        let mut credit = bill_family_record(102, 8, &[1, 0x3f, 1]);
        credit.raw_page_number = 17;
        credit.record_id = 3;
        let rows = vec![debit, credit];
        let is_bill = |bytes: &[u8]| MaterializedBillPostingRow::parse(bytes).is_ok();
        assert!(validate_forwarding_aliases(
            &rows,
            &[((6, 0), (17, 2)), ((6, 1), (17, 3))],
            is_bill
        ));
        for aliases in [
            vec![((17, 2), (17, 2))],
            vec![((6, 0), (99, 2))],
            vec![((6, 0), (17, 8))],
            vec![((6, 0), (17, 2)), ((6, 1), (17, 2))],
            vec![((6, 0), (17, 2)), ((6, 0), (17, 3))],
            vec![((6, 0), (6, 1)), ((6, 1), (6, 0))],
        ] {
            assert!(!validate_forwarding_aliases(&rows, &aliases, is_bill));
        }
        let mut invalid_destination = rows.clone();
        invalid_destination[0].bytes = vec![9, 0, 0x44, 17, 0, 0, 0, 3, 0];
        assert!(!validate_forwarding_aliases(
            &invalid_destination,
            &[((6, 0), (17, 2))],
            is_bill
        ));
        let mut duplicate_location = rows;
        duplicate_location[1].record_id = 2;
        assert!(!validate_forwarding_aliases(
            &duplicate_location,
            &[((6, 0), (17, 2))],
            is_bill
        ));
    }

    pub(super) fn accounting_coverage_page(
        page_number: u32,
        table_id: u32,
        records: &[Vec<u8>],
    ) -> crate::EnterpriseTablePageCandidateGroup {
        let mut page = [0_u8; opensqlany::MATERIALIZED_TABLE_PAGE_LEN];
        page[..4].copy_from_slice(&page_number.to_le_bytes());
        page[0x10] = 4;
        page[0x18..0x1c].copy_from_slice(&table_id.to_le_bytes());
        page[0x16..0x18].copy_from_slice(&(records.len() as u16).to_le_bytes());
        let mut offset = 0x300_usize;
        for (slot, record) in records.iter().enumerate() {
            if offset % 512 + record.len() > 512 {
                offset = offset.next_multiple_of(512);
            }
            let entry = 0x1c + slot * 2;
            page[entry..entry + 2].copy_from_slice(&((offset - 0x1c) as u16).to_le_bytes());
            page[offset..offset + record.len()].copy_from_slice(record);
            offset += record.len();
        }
        let trailer: [u8; 12] = page[0xff0..0xffc].try_into().unwrap();
        let header_06: [u8; 6] = page[0x06..0x0c].try_into().unwrap();
        let header_0c: [u8; 4] = page[0x0c..0x10].try_into().unwrap();
        let header_12: [u8; 2] = page[0x12..0x14].try_into().unwrap();
        page[0x06..0x0c].copy_from_slice(&trailer[2..8]);
        page[0x0c..0x10].copy_from_slice(&trailer[8..12]);
        page[0x12..0x14].copy_from_slice(&trailer[0..2]);
        page[0xff0..0xff2].copy_from_slice(&header_12);
        page[0xff2..0xff8].copy_from_slice(&header_06);
        page[0xff8..0xffc].copy_from_slice(&header_0c);
        let key = 0x019f_5a00_u32 + page_number;
        for sector in 0..8 {
            let start = sector * 512;
            opensqlany::permute_sector_in_place(
                &mut page[start..start + 512],
                0,
                if sector == 7 { 16 } else { 0 },
                -(key.wrapping_sub(sector as u32) as i32),
            )
            .unwrap();
        }
        let candidates = crate::materialize_enterprise_table_page_candidates_with_key(
            &page,
            u64::from(page_number),
            crate::EnterprisePageTransformKey::from_high_word(0x019f),
        )
        .unwrap();
        crate::EnterpriseTablePageCandidateGroup {
            raw_page_number: u64::from(page_number),
            candidates,
            directory_counts: Vec::new(),
        }
    }

    #[test]
    fn check_empty_surplus_preserves_records_and_requires_complete_coverage() {
        let storage = CHECK_PREFIX_ONE_DECLARED_4096_POINTER_16;
        let mut schema = RowSchema::new(vec![
            ColumnDef::new(1, "reserved", ColumnType::Integer, 8, false),
            ColumnDef::new(2, "target_id", ColumnType::Integer, 4, true),
            ColumnDef::new(3, "transaction_id", ColumnType::Integer, 4, true),
            ColumnDef::new(4, "account_id", ColumnType::Integer, 4, true),
            ColumnDef::new(5, "transaction_date", ColumnType::Date, 4, false),
            ColumnDef::new(6, "transaction_view_type", ColumnType::SmallInt, 2, false),
            ColumnDef::new(7, "source_account", ColumnType::Integer, 4, false),
            ColumnDef::new(8, "absent_first", ColumnType::Integer, 4, true),
            ColumnDef::new(9, "absent_second", ColumnType::Integer, 4, true),
        ]);
        // Explicit synthetic columns span the fixed Check envelope up to
        // its amount at +0x53, using the same nullable map as the carrier.
        for id in 10..=32 {
            let width = match id {
                10..=29 => 2,
                30..=31 => 4,
                _ => 1,
            };
            schema.columns.push(ColumnDef::new(
                id,
                format!("unused_{id}"),
                ColumnType::Integer,
                width,
                false,
            ));
        }
        schema.columns.push(ColumnDef::new(
            33,
            "amount_amt",
            ColumnType::Numeric,
            20,
            true,
        ));
        schema.boolean_tail = storage.boolean_tail;
        schema.numeric_layout = storage.numeric_layout;
        schema.enum_layout = storage.enum_layout;
        schema.variable_overflow_layout = storage.variable_overflow_layout;
        schema.variable_length_layout = storage.variable_length_layout;
        schema.null_bitmap_layout = storage.null_bitmap_layout;
        schema.null_bitmap_coverage = storage.null_bitmap_coverage;
        schema.row_prefix_layout = storage.row_prefix_layout;
        let companion =
            check_companion_record(103, 100, crate::MATERIALIZED_CHECK_VOID_COMPANION_LONG_LEN);
        let mut monetary = check_record(101, 100, 7, [2, 0xbf, 0, 1]).bytes;
        monetary[0x18..0x1c].copy_from_slice(&194_516_640_u32.to_le_bytes());
        monetary[0x1c..0x1e].copy_from_slice(&3_u16.to_le_bytes());
        let table_id = Enterprise24AccountingTable::CheckLine.id();
        let live = accounting_coverage_page(1, table_id, &[companion.bytes, monetary]);
        let empty = accounting_coverage_page(2, table_id, &[]);
        let scan = EnterpriseTableScan {
            target_table_id: Enterprise24AccountingTable::CheckLine.id(),
            candidate_groups: vec![live.clone()],
            table_id_conflicts: Vec::new(),
            census: crate::EnterpriseTableScanCensus::default(),
        };
        let expectation = Enterprise24TableCoverageExpectation {
            logical_records: 2,
            table_pages: 1,
            external_table_pages: 0,
        };
        let collect = |scan: &EnterpriseTableScan, expectation| {
            collect_enterprise24_check_prefix_table_rows(scan, &schema, expectation).unwrap()
        };
        let ordinary = collect(&scan, expectation);
        assert!(ordinary.coverage.is_complete(), "{:?}", ordinary.coverage);
        assert_eq!(ordinary.coverage.certified_empty_surplus_page_groups, 0);
        let mut surplus = scan.clone();
        surplus.candidate_groups.push(empty.clone());
        let certified = collect(&surplus, expectation);
        assert!(certified.coverage.is_complete());
        assert_eq!(certified.coverage.candidate_page_groups, 2);
        assert_eq!(certified.coverage.expected_table_pages, Some(1));
        assert_eq!(certified.coverage.certified_empty_surplus_page_groups, 1);
        assert_eq!(certified.records, ordinary.records);
        let posting = &certified.records[1];
        assert_eq!(posting.record_id, 1);
        let physical = MaterializedCheckPostingRow::parse(&posting.bytes).unwrap();
        assert_eq!(physical.target_record_number(), 101);
        assert_eq!(physical.account_record_number(), 7);
        assert_eq!(physical.signed_cents(), 100);
        assert_eq!(
            prefix_value_by_column_name(&schema, &posting.partial, "target_id").unwrap(),
            Some(&Value::Integer(101))
        );
        assert_eq!(
            prefix_value_by_column_name(&schema, &posting.partial, "account_id").unwrap(),
            Some(&Value::Integer(7))
        );
        assert_eq!(
            prefix_value_by_column_name(&schema, &posting.partial, "amount_amt").unwrap(),
            Some(&Value::EnterpriseNumeric(EnterpriseNumericToken {
                marker: 0xbf,
                digits: vec![0, 1],
            }))
        );

        let mut duplicate_empty = surplus.clone();
        duplicate_empty.candidate_groups.push(empty.clone());
        let mut missing_live = surplus.clone();
        missing_live.candidate_groups.remove(0);
        let mut nonempty_surplus = scan.clone();
        nonempty_surplus.candidate_groups.push(live.clone());
        let mut conflicting_directory = surplus.clone();
        conflicting_directory.candidate_groups[1]
            .candidates
            .extend(live.candidates);
        let mut unavailable_candidates = surplus.clone();
        unavailable_candidates.candidate_groups[1]
            .candidates
            .clear();
        let mut malformed_row = surplus.clone();
        malformed_row.candidate_groups[0] =
            accounting_coverage_page(1, table_id, &[vec![4, 0, 0x40, 0]]);
        for altered in [
            duplicate_empty,
            missing_live,
            nonempty_surplus,
            conflicting_directory,
            unavailable_candidates,
            malformed_row,
        ] {
            let rejected = collect(&altered, expectation);
            assert!(!rejected.coverage.is_complete());
            assert_eq!(rejected.coverage.certified_empty_surplus_page_groups, 0);
        }
        for altered in [
            Enterprise24TableCoverageExpectation {
                logical_records: 3,
                ..expectation
            },
            Enterprise24TableCoverageExpectation {
                table_pages: 3,
                ..expectation
            },
        ] {
            assert!(!collect(&surplus, altered).coverage.is_complete());
        }

        // An unavailable page cannot count as an observed nonempty page,
        // even when all claimed rows are present on another page.
        let mut unavailable = empty;
        unavailable.candidates.clear();
        let two_pages = Enterprise24TableCoverageExpectation {
            table_pages: 2,
            ..expectation
        };
        let mut exact_with_unavailable = scan;
        exact_with_unavailable
            .candidate_groups
            .push(unavailable.clone());
        let mut surplus_with_unavailable = surplus;
        surplus_with_unavailable.candidate_groups.push(unavailable);
        for altered in [exact_with_unavailable, surplus_with_unavailable] {
            let rejected = collect(&altered, two_pages);
            assert!(!rejected.coverage.is_complete());
            assert_eq!(rejected.coverage.unresolved_records, 1);
            assert_eq!(rejected.coverage.certified_empty_surplus_page_groups, 0);
        }
    }

    #[test]
    fn certified_empty_page_drift_cannot_cover_missing_rows_or_other_tables() {
        let coverage = Enterprise24PartialTableCoverage {
            table_id: 3078,
            candidate_page_groups: 4,
            expected_table_pages: Some(3),
            expected_external_table_pages: Some(0),
            expected_logical_records: Some(11),
            resolved_records: 11,
            certified_empty_surplus_page_groups: 1,
            ..Enterprise24PartialTableCoverage::default()
        };
        assert!(coverage.complete());
        for altered in [
            Enterprise24PartialTableCoverage {
                resolved_records: 10,
                ..coverage.clone()
            },
            Enterprise24PartialTableCoverage {
                candidate_directory_disagreements: 1,
                ..coverage.clone()
            },
            Enterprise24PartialTableCoverage {
                unresolved_records: 1,
                ..coverage.clone()
            },
            Enterprise24PartialTableCoverage {
                decode_failures: 1,
                ..coverage.clone()
            },
            Enterprise24PartialTableCoverage {
                candidate_page_groups: 2,
                ..coverage.clone()
            },
            Enterprise24PartialTableCoverage {
                candidate_page_groups: 5,
                certified_empty_surplus_page_groups: 2,
                ..coverage.clone()
            },
            Enterprise24PartialTableCoverage {
                table_id: 3042,
                ..coverage
            },
        ] {
            assert!(!altered.complete());
        }
    }

    #[test]
    fn external_text_payload_must_fill_one_exact_uncontinued_segment() {
        let mut segment = vec![7, 0, 0];
        segment.extend_from_slice(b"memo");
        assert!(is_r21_bill_external_text_payload(&segment));
        let mut extra = segment.clone();
        extra.push(b'x');
        assert!(!is_r21_bill_external_text_payload(&extra));
        for (offset, value) in [(0, 6), (1, 1), (2, 1), (3, 0)] {
            let mut altered = segment.clone();
            altered[offset] = value;
            assert!(!is_r21_bill_external_text_payload(&altered));
        }
        assert!(!is_r21_bill_external_text_payload(&segment[..6]));
        assert!(!is_r21_bill_external_text_payload(&[3, 0, 0]));
        assert!(!is_r21_bill_external_text_payload(&[4, 0, 0, b' ']));
    }

    #[test]
    fn lifecycle_excluded_accounts_do_not_inflate_decoded_account_coverage() {
        let selected = Account::new(
            AccountId::new("synthetic-account").unwrap(),
            "Synthetic Account",
            AccountType::Asset,
            true,
        )
        .unwrap();
        let physical_candidates = 2_u64;
        let excluded_accounts = 1_u64;
        let selected_accounts = physical_candidates - excluded_accounts;
        let handoff = DecodedAccounts::new(
            SourceSnapshotId::new("synthetic-mini-store").unwrap(),
            DecoderIdentity::new("synthetic-account-pipeline").unwrap(),
            [selected],
            CompleteCoverage::new(selected_accounts, selected_accounts).unwrap(),
        );
        assert!(handoff.is_ok());
    }

    #[test]
    fn synthetic_mini_store_candidate_consensus_never_selects_divergent_prefixes() {
        let left = Enterprise24PartialRecordCandidate {
            bytes: vec![4, 0, 0, 1],
            partial: partial(7),
        };
        let same_prefix_other_opaque_tail = Enterprise24PartialRecordCandidate {
            bytes: vec![4, 0, 0, 9],
            partial: partial(7),
        };
        let divergent = Enterprise24PartialRecordCandidate {
            bytes: vec![4, 0, 0, 2],
            partial: partial(8),
        };
        assert!(
            resolve_enterprise24_partial_record_candidates(&[
                left.clone(),
                same_prefix_other_opaque_tail,
            ])
            .is_some()
        );
        assert!(resolve_enterprise24_partial_record_candidates(&[left, divergent]).is_none());
    }

    #[test]
    fn directory_consensus_uses_only_common_present_slots_and_flags_divergence() {
        // Candidate zero declares four slots; candidate one declares five.
        // Slot one is present in only one candidate, slots two and three are
        // agreed empty, and the extra fifth slot is outside candidate zero's
        // directory domain. Only slot zero may enter a consensus decoder.
        let present = [
            [true, true, false, false, false],
            [true, false, false, false, true],
        ];
        let consensus = candidate_directory_consensus(&[4, 5], |candidate, record| {
            present[candidate][usize::from(record)]
        });
        assert_eq!(consensus.common_record_ids, vec![0]);
        assert_eq!(consensus.agreed_empty_record_ids, vec![2, 3]);
        assert_eq!(consensus.disagreement_record_count, 2);
    }

    #[test]
    fn directory_consensus_accepts_agreed_empty_slots_without_source_rows() {
        let present = [[true, false, true], [true, false, true]];
        let consensus = candidate_directory_consensus(&[3, 3], |candidate, record| {
            present[candidate][usize::from(record)]
        });
        assert_eq!(consensus.common_record_ids, vec![0, 2]);
        assert_eq!(consensus.agreed_empty_record_ids, vec![1]);
        assert_eq!(consensus.disagreement_record_count, 0);
    }
}
