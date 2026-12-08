//! Evidence for consecutive unpriced split targets on a posted Check.
//! Each edge is admitted only after tracing its full family from the unique
//! posted header to the final priced target.
use crate::{
    AccountingDate, Enterprise24AccountingTable, EnterpriseTableStoreScan,
    MaterializedCheckVoidCompanionCarrier, MaterializedPostingDate, MaterializedSysTableCollection,
    SysColumn, TransactionId,
    bank_field_cursor::{BankColumn, walk_bank_fields},
    check_documents::CheckHeaderIndex,
    materialized_numeric::MaterializedPostingCents,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Default)]
pub(crate) struct CheckSplitLinks(BTreeMap<u32, Edge>);

#[derive(Debug)]
struct Edge {
    master: u32,
    date: AccountingDate,
    next: u32,
    sibling: u32,
    source: VerifiedCheckPosting,
    detail: VerifiedCheckPosting,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct VerifiedCheckPosting {
    pub(crate) target: u64,
    pub(crate) account: u64,
    pub(crate) cents: i64,
}

#[derive(Clone, Copy, Debug)]
enum Role {
    Source { account: u32, cents: i64 },
    Unpriced,
    Detail { account: u32, cents: i64 },
}

struct Target {
    id: u32,
    master: u32,
    next: Option<u32>,
    sibling: Option<u32>,
    date: Option<AccountingDate>,
    order: Option<u32>,
    role: Option<Role>,
}

fn integer(field: Option<&[u8]>) -> Option<u32> {
    Some(u32::from_le_bytes(field?.try_into().ok()?))
}

impl Target {
    fn decode(bytes: &[u8], layout: &[BankColumn]) -> Option<Self> {
        let mut fields = [None; 90];
        if layout.len() != fields.len() || bytes.get(2) != Some(&0) {
            return None;
        }
        let mut saw_next = false;
        let tail = walk_bank_fields(bytes, 3, layout, |ordinal, v| {
            fields[ordinal - 1] = v;
            saw_next |= ordinal == 11;
            Some(())
        });
        // Financial selection recognizes these envelopes before considering
        // ordinary targets. Only their identities and catalog-decoded prefix
        // participate in ownership checks. Their suffix may be opaque, and
        // the financial strategy still verifies the separate void lifecycle.
        if let Ok(companion) = MaterializedCheckVoidCompanionCarrier::parse(bytes) {
            let id = companion.target_record_number();
            let master = companion.master_record_number();
            if !saw_next
                || id == master
                || integer(fields[0]) != Some(id)
                || integer(fields[1]) != Some(master)
            {
                return None;
            }
            return Some(Self {
                id,
                master,
                next: integer(fields[10]).filter(|&v| v != 0),
                sibling: None,
                date: None,
                order: None,
                role: None,
            });
        }
        if !tail?.is_empty() {
            return None;
        }
        let field = |ord: usize| fields[ord - 1];
        let role = (|| {
            if field(5) != Some(&[3, 0])
                || field(27) != Some(&[0])
                || field(28) != Some(&[0])
                || field(33) != Some(&[1])
                || field(6).is_some()
                || !field(60)
                    .is_some_and(|id| id.len() == 16 && id.iter().all(u8::is_ascii_alphanumeric))
                || field(76).is_some()
                || field(77) != Some(&1f32.to_le_bytes())
            {
                return None;
            }
            let source = field(26) == Some(&[1]);
            // The catalog distinguishes a NULL monetary field from an explicit zero.
            let decimal_fields = layout
                .iter()
                .enumerate()
                .filter(|(_, c)| c.0 == 3)
                .map(|(i, _)| i + 1);
            if field(3).is_none()
                && !source
                && bytes.len() == 151
                && bytes[3] == 0x64
                && decimal_fields.clone().all(|ord| field(ord).is_none())
            {
                return Some(Role::Unpriced);
            }
            if bytes[3] != 0xe4 {
                return None;
            }
            let account = integer(field(3)).filter(|&id| id != 0)?;
            let token = field(25)?;
            let cents = MaterializedPostingCents::parse(token).ok()?.signed_cents();
            // Principal, net and foreign amounts must agree at unit exchange rate.
            // The detail also carries the same gross amount.
            if cents == 0
                || field(64) != Some(token)
                || field(78) != Some(token)
                || !decimal_fields.clone().all(|ord| match ord {
                    25 | 64 | 78 => true,
                    40 if source => matches!(field(ord), None | Some([0, 0x81])),
                    65 if !source => field(ord) == Some(token),
                    _ => field(ord).is_none(),
                })
            {
                return None;
            }
            Some(if source {
                Role::Source { account, cents }
            } else {
                Role::Detail { account, cents }
            })
        })();
        Some(Self {
            id: integer(field(1)).filter(|&id| id != 0)?,
            master: integer(field(2)).filter(|&id| id != 0)?,
            date: integer(field(4))
                .and_then(|v| MaterializedPostingDate::from_raw_bits(v).ok())
                .map(|v| v.accounting_date()),
            next: integer(field(11)).filter(|&id| id != 0),
            sibling: integer(field(14)),
            order: integer(field(88)),
            role,
        })
    }
}

impl CheckSplitLinks {
    pub(crate) fn from_scan(
        scan: &EnterpriseTableStoreScan,
        tables: &MaterializedSysTableCollection,
        columns: &[SysColumn],
        headers: &CheckHeaderIndex,
    ) -> Self {
        let table = Enterprise24AccountingTable::CheckLine;
        let Some((groups, cols)) = scan.attested_line_table(table, tables, columns) else {
            return Self::default();
        };
        // Only masters with multiple compact targets can contain a chained link.
        // This screening pass cannot authorize an edge; all physical alternatives
        // are checked below before building any evidence.
        let mut compact_masters = BTreeSet::new();
        let possible = groups
            .iter()
            .filter_map(|group| group.candidates.first())
            .any(|candidate| {
                let page = candidate.table_page();
                (0..page.record_count())
                    .filter_map(|slot| page.record(slot).ok())
                    .any(|row| {
                        let bytes = row.bytes();
                        bytes.len() == 151
                            && bytes[2..4] == [0, 0x64]
                            && integer(bytes.get(16..20))
                                .is_some_and(|master| !compact_masters.insert(master))
                    })
            });
        if !possible {
            return Self::default();
        }
        let layout: Vec<_> = cols
            .iter()
            .map(|c| (c.domain_id, c.width as usize, c.nulls == b'Y'))
            .collect();
        let mut nodes = BTreeMap::new();
        let mut unique = true;
        let agreed = scan.visit_consensus_records(table.id(), |bytes| {
            if let Some(node) = Target::decode(bytes, &layout) {
                unique &= nodes.insert(node.id, node).is_none();
            } else {
                unique = false;
            }
        });
        if !agreed
            || !unique
            || tables
                .table(table.id())
                .is_none_or(|table| table.row_count != nodes.len() as u64)
        {
            return Self::default();
        }
        Self::from_targets(&nodes, |master, date| {
            headers
                .lookup(
                    &TransactionId::from_enterprise24_record(u64::from(master)),
                    date,
                )?
                .split_source()
        })
    }

    fn from_targets(
        nodes: &BTreeMap<u32, Target>,
        root_for: impl Fn(u32, AccountingDate) -> Option<u32>,
    ) -> Self {
        let mut master_sizes = BTreeMap::<u32, usize>::new();
        let mut incoming = BTreeMap::<u32, usize>::new();
        for target in nodes.values() {
            *master_sizes.entry(target.master).or_default() += 1;
            if let Some(id) = target.next {
                *incoming.entry(id).or_default() += 1;
            }
        }
        let mut output = Self::default();
        for source in nodes.values() {
            let Some(Role::Source { account, cents }) = source.role else {
                continue;
            };
            let Some(date) = source.date else { continue };
            if source.sibling.is_some()
                || source.order != Some(0)
                || source.id == source.master
                || nodes.contains_key(&source.master)
                || incoming.contains_key(&source.id)
                || root_for(source.master, date) != Some(source.id)
            {
                continue;
            }
            let mut links = Vec::new();
            let mut next = source.next;
            while let Some(target) = next.and_then(|v| nodes.get(&v)) {
                if target.master != source.master
                    || target.date != Some(date)
                    || target.order.and_then(|v| usize::try_from(v).ok()) != Some(links.len() + 1)
                    || target.sibling != Some(account)
                    || incoming.get(&target.id) != Some(&1)
                {
                    break;
                }
                match target.role {
                    Some(Role::Unpriced) => {
                        links.push(target);
                        next = target.next;
                    }
                    Some(Role::Detail {
                        account: detail_account,
                        cents: opposite,
                    }) => {
                        if links.len() >= 2
                            && target.next.is_none()
                            && detail_account != account
                            && cents.checked_neg() == Some(opposite)
                            && master_sizes.get(&source.master) == Some(&(links.len() + 2))
                        {
                            for pair in links.windows(2) {
                                output.0.insert(
                                    pair[0].id,
                                    Edge {
                                        master: source.master,
                                        date,
                                        next: pair[1].id,
                                        sibling: account,
                                        source: VerifiedCheckPosting {
                                            target: u64::from(source.id),
                                            account: u64::from(account),
                                            cents,
                                        },
                                        detail: VerifiedCheckPosting {
                                            target: u64::from(target.id),
                                            account: u64::from(detail_account),
                                            cents: opposite,
                                        },
                                    },
                                );
                            }
                        }
                        break;
                    }
                    _ => break,
                }
            }
        }
        output
    }

    pub(crate) fn verified_endpoints(
        &self,
        master: u64,
        date: AccountingDate,
        target: u64,
        next: u64,
        sibling: u64,
    ) -> Option<(VerifiedCheckPosting, VerifiedCheckPosting)> {
        let edge = self.0.get(&u32::try_from(target).ok()?)?;
        (u64::from(edge.master) == master
            && edge.date == date
            && u64::from(edge.next) == next
            && u64::from(edge.sibling) == sibling)
            .then_some((edge.source, edge.detail))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::check_documents::tests::{encode, layout};

    pub(crate) fn chain_fixture(
        master: u32,
        targets: [u32; 4],
        accounts: [u32; 2],
        date_raw: u32,
    ) -> (Vec<u8>, Vec<Vec<u8>>) {
        let u = |v: u32| v.to_le_bytes().to_vec();
        let i = |v: u16| v.to_le_bytes().to_vec();
        let id = b"TESTPARTY1234567".to_vec();
        let header = encode(
            3045,
            BTreeMap::from([
                (1, u(master)),
                (2, u(targets[0])),
                (3, u(date_raw)),
                (4, i(3)),
                (6, u(7)),
                (9, id.clone()),
                (16, b"0007".to_vec()),
                (22, vec![1]),
                (29, i(101)),
                (35, b"Check header".to_vec()),
            ]),
        );
        let lines = targets
            .iter()
            .enumerate()
            .map(|(index, &target)| {
                let mut fields = BTreeMap::from([
                    (1, u(target)),
                    (2, u(master)),
                    (4, u(date_raw)),
                    (5, i(3)),
                    (8, u(7)),
                    (11, u(targets.get(index + 1).copied().unwrap_or(0))),
                    (15, id.clone()),
                    (16, u(0)),
                    (18, u(1)),
                    (19, u(1)),
                    (20, u(1)),
                    (21, u(1)),
                    (24, u(1)),
                    (26, vec![u8::from(index == 0)]),
                    (33, vec![1]),
                    (34, vec![u8::from(index == 1 || index == 2)]),
                    (36, i(0)),
                    (38, i(101)),
                    (39, i(if index == 0 { 101 } else { 105 })),
                    (41, i(0)),
                    (56, i(0)),
                    (60, id.clone()),
                    (77, 1f32.to_le_bytes().to_vec()),
                    (81, i(0)),
                    (88, u(index as u32)),
                ]);
                if index != 0 {
                    fields.insert(14, u(accounts[0]));
                }
                if index == 0 || index == 3 {
                    let token = vec![1, if index == 0 { 0x40 } else { 0xc0 }, 7];
                    for ordinal in [25, 64, 78] {
                        fields.insert(ordinal, token.clone());
                    }
                    if index == 0 {
                        fields.insert(22, b"0007".to_vec());
                        fields.insert(23, b"00000000000000000007".to_vec());
                        fields.insert(40, vec![0, 0x81]);
                        fields.insert(63, b"Bank line".to_vec());
                    } else {
                        fields.insert(65, token);
                        fields.insert(63, b"Expense line".to_vec());
                    }
                    fields.insert(3, u(if index == 0 { accounts[0] } else { accounts[1] }));
                }
                encode(3047, fields)
            })
            .collect();
        (header, lines)
    }

    #[test]
    fn opaque_void_companions_preserve_ownership_without_becoming_chain_members() {
        let date = MaterializedPostingDate::from_ymd(2002, 3, 4).unwrap();
        let (_, rows) = chain_fixture(70, [501, 89, 675, 207], [11, 12], date.raw_bits());
        let cols = layout(3047);
        let mut fields = BTreeMap::new();
        walk_bank_fields(&rows[1], 3, &cols, |ord, value| {
            if let Some(v) = value {
                fields.insert(ord, v.to_vec());
            }
            Some(())
        })
        .unwrap();
        let opaque = |id: u32, master: u32, next: u32, len: usize| {
            let mut fields = fields.clone();
            for (ord, v) in [(1, id), (2, master), (11, next)] {
                fields.insert(ord, v.to_le_bytes().to_vec());
            }
            let mut bytes = encode(3047, fields);
            bytes.resize(len, 0xff);
            bytes[..2].copy_from_slice(&(len as u16).to_le_bytes());
            bytes
        };
        let len = crate::MATERIALIZED_CHECK_VOID_COMPANION_LEN;
        let lookup = |extra: &[u8]| {
            let mut nodes = BTreeMap::new();
            for b in rows.iter().map(Vec::as_slice).chain([extra]) {
                let n = Target::decode(b, &cols)?;
                if nodes.insert(n.id, n).is_some() {
                    return None;
                }
            }
            CheckSplitLinks::from_targets(&nodes, |_, _| Some(501)).verified_endpoints(
                70,
                date.accounting_date(),
                89,
                675,
                11,
            )
        };
        let unrelated = opaque(90, 96, 0, len);
        let node = Target::decode(&unrelated, &cols).unwrap();
        assert_eq!((node.id, node.master, node.next), (90, 96, None));
        assert!(node.role.is_none());
        assert!(lookup(&unrelated).is_some());
        assert!(lookup(&opaque(89, 96, 0, len)).is_none()); // duplicate target ID
        assert!(lookup(&opaque(90, 70, 0, len)).is_none()); // extra same-master member
        assert!(lookup(&opaque(90, 96, 675, len)).is_none()); // conflicting incoming edge
        assert!(lookup(&opaque(90, 96, 0, len - 1)).is_none()); // unsupported opaque envelope
    }

    #[test]
    fn malformed_physical_fields_cannot_attest_the_chain() {
        let day = MaterializedPostingDate::from_ymd(2002, 3, 4).unwrap();
        let (_, rows) = chain_fixture(70, [501, 89, 675, 207], [11, 12], day.raw_bits());
        let cols = layout(3047);
        for (node, ordinal, replacement) in [
            (0, 64, vec![1, 0x40, 8]),            // disagrees with the principal
            (3, 65, vec![0, 0x81]),               // a real zero gross amount
            (1, 3, 11u32.to_le_bytes().to_vec()), // assigned account
            (1, 25, vec![0, 0x81]),               // present zero, rather than an unpriced link
            (2, 6, 9u32.to_le_bytes().to_vec()),  // an item split
            (2, 28, vec![1]),                     // memorized transaction
        ] {
            let mut fields = BTreeMap::new();
            walk_bank_fields(&rows[node], 3, &cols, |ord, field| {
                if let Some(value) = field {
                    fields.insert(ord, value.to_vec());
                }
                Some(())
            })
            .unwrap();
            fields.insert(ordinal, replacement);
            let modified = encode(3047, fields);
            assert!(Target::decode(&modified, &cols).unwrap().role.is_none());
        }
    }

    #[test]
    fn link_evidence_requires_the_entire_ordered_family_and_matching_header() {
        let date = MaterializedPostingDate::from_ymd(2002, 3, 4).unwrap();
        let (_, bytes) = chain_fixture(70, [501, 89, 675, 207], [11, 12], date.raw_bits());
        let columns = layout(3047);
        let decode = || {
            bytes
                .iter()
                .map(|b| {
                    let node = Target::decode(b, &columns).unwrap();
                    (node.id, node)
                })
                .collect::<BTreeMap<_, _>>()
        };
        let lookup = |nodes: &BTreeMap<_, _>, root: u32| {
            CheckSplitLinks::from_targets(nodes, |_, _| Some(root)).verified_endpoints(
                70,
                date.accounting_date(),
                89,
                675,
                11,
            )
        };
        assert_eq!(
            lookup(&decode(), 501),
            Some((
                VerifiedCheckPosting {
                    target: 501,
                    account: 11,
                    cents: -700
                },
                VerifiedCheckPosting {
                    target: 207,
                    account: 12,
                    cents: 700
                }
            ))
        );
        assert_eq!(lookup(&decode(), 89), None);
        for (id, mutation) in [(89, 0), (89, 1), (675, 2), (207, 3), (501, 4)] {
            let mut nodes = decode();
            let n = nodes.get_mut(&id).unwrap();
            match mutation {
                0 => n.next = Some(89),
                1 => n.master = 71,
                2 => n.order = Some(1),
                3 => {
                    n.role = Some(Role::Detail {
                        account: 11,
                        cents: 700,
                    })
                }
                _ => {
                    n.role = Some(Role::Source {
                        account: 11,
                        cents: -699,
                    })
                }
            }
            assert_eq!(lookup(&nodes, 501), None);
        }
        let mut nodes = decode();
        nodes.insert(
            97,
            Target {
                id: 97,
                master: 98,
                next: Some(675),
                sibling: None,
                date: None,
                order: None,
                role: None,
            },
        );
        assert_eq!(lookup(&nodes, 501), None);
    }
}
