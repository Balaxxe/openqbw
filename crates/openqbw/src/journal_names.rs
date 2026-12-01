//! Snapshot-local display names used by General Journal postings.
//!
//! Name identifiers are scoped to the QuickBooks list that owns them. Only
//! bounded, individually materialized list rows in the supported catalog are
//! used. Missing names never fall back to phone/address text or a print name.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use crate::{
    EnterprisePageTransformKey, EnterpriseTableStoreScan, MaterializedSysTableCollection,
    SysColumn, enterprise24_r21_schema_fingerprint,
    materialized_general_journal_posting::decode_journal_text,
};

/// QuickBooks list owning a journal name reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum JournalNameKind {
    /// Customer or job.
    Customer,
    /// Vendor.
    Vendor,
    /// Employee.
    Employee,
    /// Other name.
    Other,
}

struct NameTable {
    kind: JournalNameKind,
    id: u32,
    catalog_name: &'static str,
    schema_fingerprint: u64,
    row_kind: u8,
    id_offset: usize,
    parent_bit: usize,
}

// Independently attested Enterprise 24 catalog schemas and materialized
// prefix layouts. An employee or other-name reference stays unresolved until
// its list layout is attested by nonempty source rows and native reports.
const NAME_TABLES: [NameTable; 2] = [
    NameTable {
        kind: JournalNameKind::Customer,
        id: 3067,
        catalog_name: "abmc_customer_user",
        schema_fingerprint: 0xb235_0356_eabf_ed85,
        row_kind: 4,
        id_offset: 8,
        parent_bit: 12,
    },
    NameTable {
        kind: JournalNameKind::Vendor,
        id: 3144,
        catalog_name: "abmc_vendor_user",
        schema_fingerprint: 0xae59_f5a1_dbcf_2f96,
        row_kind: 8,
        id_offset: 9,
        parent_bit: 8,
    },
];

/// Lookup of uniquely identified display names in one QBW snapshot.
#[derive(Default, Debug)]
pub struct GeneralJournalNameIndex {
    names: BTreeMap<(JournalNameKind, u32), Option<String>>,
}

impl GeneralJournalNameIndex {
    /// Collect display names bound to this file's catalog and page inventory.
    /// Only an incomplete list can use the existing adjacent-parity recovery
    /// method. The supplementary list must agree with its independently
    /// declared size and every previously recovered identity and value.
    pub fn from_store(
        store: &opensqlany::PageStore,
        key: EnterprisePageTransformKey,
        scan: &EnterpriseTableStoreScan,
        tables: &MaterializedSysTableCollection,
        columns: &[SysColumn],
    ) -> Self {
        let mut index = Self::default();
        let supplemental = std::cell::OnceCell::new();
        for table in &NAME_TABLES {
            let Some(expected) = list_expectation(table, tables, columns) else {
                continue;
            };
            let Some(mut list) = collect_list(scan, table) else {
                continue;
            };
            if list.coverage != expected {
                if !list.coverage.is_deficit_of(expected) {
                    continue;
                }
                let Some((extra_scan, extra_tables, extra_columns)) =
                    supplemental.get_or_init(|| {
                        let keys =
                            crate::discover_enterprise_page_transform_key_candidates_in_store(
                                store,
                            )
                            .ok()?;
                        let witnessed = |high| {
                            keys.iter().any(|k| {
                                k.is_negative() == key.is_negative()
                                    && k.high_word() == high
                                    && k.decisive_witness_count() != 0
                            })
                        };
                        if !witnessed(key.high_word()) || !witnessed(key.high_word() ^ 1) {
                            return None;
                        }
                        let pair = key.with_adjacent_high_word();
                        Some((
                            crate::scan_enterprise_table_store(store, pair).ok()?,
                            crate::collect_materialized_systables(store, pair).ok()?,
                            crate::collect_materialized_syscolumns(store, pair).ok()?,
                        ))
                    })
                else {
                    continue;
                };
                if list_expectation(table, extra_tables, &extra_columns.columns) != Some(expected) {
                    continue;
                }
                let Some(extra_list) = collect_list(extra_scan, table) else {
                    continue;
                };
                if !extra_list.completes(&list, expected) {
                    continue;
                }
                list = extra_list;
            }
            index.names.extend(list.names);
        }
        index
    }

    /// Resolve one typed reference. A missing, deleted, or ambiguous list
    /// entry is not equivalent to a blank name on a posting.
    #[must_use]
    pub fn resolve(&self, kind: JournalNameKind, id: u32) -> Option<&str> {
        self.names.get(&(kind, id))?.as_deref()
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Coverage {
    rows: u64,
    pages: u64,
}

impl Coverage {
    fn is_deficit_of(self, expected: Self) -> bool {
        self.pages < expected.pages && self.rows < expected.rows
    }
}

fn list_expectation(
    table: &NameTable,
    tables: &MaterializedSysTableCollection,
    columns: &[SysColumn],
) -> Option<Coverage> {
    tables.require_unambiguous_tables(&[table.id]).ok()?;
    let entry = tables.table(table.id)?;
    if entry.name != table.catalog_name {
        return None;
    }
    let mut schema: Vec<_> = columns.iter().filter(|c| c.table_id == table.id).collect();
    schema.sort_by_key(|c| c.column_id);
    if enterprise24_r21_schema_fingerprint(&schema) != table.schema_fingerprint {
        return None;
    }
    Some(Coverage {
        rows: entry.row_count,
        pages: u64::from(entry.table_page_count) + u64::from(entry.ext_page_count),
    })
}

struct NameList {
    names: BTreeMap<(JournalNameKind, u32), Option<String>>,
    coverage: Coverage,
}

impl NameList {
    fn completes(&self, primary: &Self, expected: Coverage) -> bool {
        self.coverage == expected
            && primary
                .names
                .iter()
                .all(|(id, name)| self.names.get(id) == Some(name))
    }
}

fn collect_list(scan: &EnterpriseTableStoreScan, table: &NameTable) -> Option<NameList> {
    let groups = scan
        .table_candidate_groups
        .get(&table.id)
        .map_or(&[][..], Vec::as_slice);
    let mut list = NameList {
        names: BTreeMap::new(),
        coverage: Coverage {
            pages: groups.len() as u64,
            rows: 0,
        },
    };
    let mut invalid_row = false;
    let mut aliases = std::collections::BTreeSet::new();
    let consensus = scan.visit_consensus_records(table.id, |bytes| {
        if let Some((id, name)) = read_name(table, bytes) {
            insert_name(&mut list.names, (table.kind, id), name);
            list.coverage.rows += 1;
        } else if let Some(destination) =
            crate::enterprise24_accounting_pipeline::forwarding_locator(bytes)
        {
            invalid_row |= !aliases.insert(destination);
        } else {
            invalid_row = true;
        }
    });
    if !consensus || invalid_row {
        return None;
    }
    // A forwarding slot is not another name. Its destination must exist in
    // this same consensus-checked list and hold an independently bounded row.
    for (page, slot) in aliases {
        let group = &groups[groups
            .binary_search_by_key(&page, |g| g.raw_page_number)
            .ok()?];
        let record = group.candidates.first()?.table_page().record(slot).ok()?;
        read_name(table, record.bytes())?;
    }
    Some(list)
}

fn insert_name(
    map: &mut BTreeMap<(JournalNameKind, u32), Option<String>>,
    key: (JournalNameKind, u32),
    name: Option<String>,
) {
    match map.entry(key) {
        Entry::Vacant(entry) => {
            entry.insert(name);
        }
        Entry::Occupied(mut entry) => {
            entry.insert(None);
        }
    }
}

// The first three columns (id and two 8-byte timestamps) are mandatory;
// the next three (two 4-byte timestamps and name) have MSB-first presence
// bits. The next three catalog columns are inline Boolean bytes.
fn read_name(table: &NameTable, bytes: &[u8]) -> Option<(u32, Option<String>)> {
    let declared = usize::from(u16::from_le_bytes(bytes.get(..2)?.try_into().ok()?));
    if declared != bytes.len() || bytes.get(2..4)? != [0x40, table.row_kind] {
        return None;
    }
    let id = u32::from_le_bytes(
        bytes
            .get(table.id_offset..table.id_offset + 4)?
            .try_into()
            .ok()?,
    );
    if id == 0 {
        return None;
    }
    let read_value = || {
        let first_map = *bytes.get(4)?;
        if first_map & 0x20 == 0 {
            return None;
        }
        let length_at = table.id_offset + 20 + 4 * ((first_map & 0xc0).count_ones() as usize);
        let length = usize::from(*bytes.get(length_at)?);
        if !(1..=42).contains(&length) {
            return None;
        }
        let end = length_at + 1 + length;
        // Inactive/hidden entries may still be named on historical journals.
        if !matches!(bytes.get(end..end + 3)?, [0 | 1, 0, 0]) {
            return None;
        }
        // The next nullable fields through parent_id are four-byte IDs.
        // The current display grammar is corroborated for standalone names.
        // A hierarchical name needs a separately verified parent display rule.
        let present = |bit: usize| bytes[4 + bit / 8] & (0x80 >> (bit % 8)) != 0;
        if present(table.parent_bit) {
            let parent_at = end + 3 + 4 * (3..table.parent_bit).filter(|bit| present(*bit)).count();
            if bytes.get(parent_at..parent_at + 4)? != [0, 0, 0, 0] {
                return None;
            }
        }
        let name = bytes.get(length_at + 1..end)?;
        if name.iter().any(u8::is_ascii_control) {
            return None;
        }
        decode_journal_text(name)
    };
    Some((id, read_value()))
}

#[cfg(test)]
pub(crate) fn synthetic_vendor_index(id: u32, name: &str) -> GeneralJournalNameIndex {
    GeneralJournalNameIndex {
        names: BTreeMap::from([((JournalNameKind::Vendor, id), Some(name.to_owned()))]),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn supplementary_dictionary_must_be_complete_and_preserve_known_names() {
        let kind = JournalNameKind::Vendor;
        let sample = |id| Some(format!("Synthetic {id}"));
        let primary = NameList {
            names: BTreeMap::from([((kind, 1), sample(1))]),
            coverage: Coverage { pages: 1, rows: 1 },
        };
        let expected = Coverage { pages: 2, rows: 2 };
        let mut extra = NameList {
            names: BTreeMap::from([((kind, 1), sample(1)), ((kind, 2), sample(2))]),
            coverage: expected,
        };
        assert!(primary.coverage.is_deficit_of(expected));
        assert!(extra.completes(&primary, expected));
        extra.coverage.rows -= 1;
        assert!(!extra.completes(&primary, expected));
        extra.coverage = expected;
        extra.names.insert((kind, 1), sample(3));
        assert!(!extra.completes(&primary, expected));
        extra.names.remove(&(kind, 1));
        assert!(!extra.completes(&primary, expected));
        assert!(!Coverage { pages: 2, rows: 1 }.is_deficit_of(expected));
        assert!(!Coverage { pages: 1, rows: 3 }.is_deficit_of(expected));
    }

    pub(crate) fn sample_vendor(id: u32, label: &[u8]) -> Vec<u8> {
        list_row(&NAME_TABLES[1], id, 0x20, label, [0, 0, 0])
    }

    fn list_row(table: &NameTable, id: u32, map: u8, label: &[u8], flags: [u8; 3]) -> Vec<u8> {
        let mut bytes = vec![0; table.id_offset + 20 + 4 * ((map & 0xc0).count_ones() as usize)];
        bytes[2..4].copy_from_slice(&[0x40, table.row_kind]);
        bytes[4] = map;
        bytes[table.id_offset..table.id_offset + 4].copy_from_slice(&id.to_le_bytes());
        if map & 0x20 != 0 {
            bytes.push(label.len() as u8);
            bytes.extend_from_slice(label);
        }
        bytes.extend(flags);
        let len = bytes.len() as u16;
        bytes[..2].copy_from_slice(&len.to_le_bytes());
        bytes
    }

    #[test]
    fn typed_names_require_the_bounded_display_field_and_a_live_entry() {
        let mut index = GeneralJournalNameIndex::default();
        let customer = &NAME_TABLES[0];
        let vendor = &NAME_TABLES[1];
        for (table, label, map) in [
            (customer, &b"SAMPLE Client"[..], 0x60),
            (vendor, &b"SAMPLE Vendor"[..], 0xe0),
        ] {
            let bytes = list_row(table, 7, map, label, [1, 0, 0]);
            let (id, name) = read_name(table, &bytes).unwrap();
            insert_name(&mut index.names, (table.kind, id), name);
        }
        assert_eq!(
            index.resolve(JournalNameKind::Vendor, 7),
            Some("SAMPLE Vendor")
        );
        assert_eq!(
            index.resolve(JournalNameKind::Customer, 7),
            Some("SAMPLE Client")
        );
        assert_eq!(index.resolve(JournalNameKind::Other, 7), None);
        assert_eq!(index.resolve(JournalNameKind::Employee, 7), None);
        let missing = list_row(vendor, 7, 0xc0, b"", [0, 0, 0]);
        assert_eq!(read_name(vendor, &missing), Some((7, None)));
        let mut child = list_row(customer, 7, 0xe0, b"SAMPLE Child", [0, 0, 0]);
        child[5] |= 0x08; // customer parent_id is nullable bit 12
        child.extend_from_slice(&123_u32.to_le_bytes());
        let size = child.len() as u16;
        child[..2].copy_from_slice(&size.to_le_bytes());
        assert_eq!(read_name(customer, &child), Some((7, None)));
        for flags in [[0, 1, 0], [0, 0, 1], [2, 0, 0]] {
            let bytes = list_row(vendor, 7, 0x20, b"SAMPLE", flags);
            assert_eq!(read_name(vendor, &bytes), Some((7, None)));
        }
        let mut bad = list_row(vendor, 7, 0xe0, b"SAMPLE", [0, 0, 0]);
        bad[vendor.id_offset + 28] = 200;
        assert_eq!(read_name(vendor, &bad), Some((7, None)));
        assert!(read_name(customer, &bad).is_none());
        bad.pop();
        assert!(read_name(vendor, &bad).is_none());
        insert_name(
            &mut index.names,
            (JournalNameKind::Vendor, 7),
            Some("SAMPLE Alias".into()),
        );
        assert_eq!(index.resolve(JournalNameKind::Vendor, 7), None);
        assert_eq!(
            index.resolve(JournalNameKind::Customer, 7),
            Some("SAMPLE Client")
        );
    }
}
