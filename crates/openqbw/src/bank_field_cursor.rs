//! Catalog-ordered inline fields in Enterprise bank transaction records.
use crate::materialized_general_journal_posting::take_journal_text;

/// Domain, width and nullable flag in physical ordinal order.
pub(crate) type BankColumn = (u16, usize, bool);

pub(crate) fn walk_bank_fields<'a>(
    bytes: &'a [u8],
    bitmap_start: usize,
    layout: &[BankColumn],
    mut visit: impl FnMut(usize, Option<&'a [u8]>) -> Option<()>,
) -> Option<&'a [u8]> {
    if usize::from(u16::from_le_bytes(bytes.get(..2)?.try_into().ok()?)) != bytes.len() {
        return None;
    }
    let nullable = layout.iter().filter(|c| c.2).count();
    let (map, mut cursor) = bytes
        .get(bitmap_start..)?
        .split_at_checked(nullable.div_ceil(8))?;
    let mut bit = 0;
    for (i, &(domain, width, nullable)) in layout.iter().enumerate() {
        if nullable {
            let present = map[bit / 8] & (0x80 >> (bit % 8)) != 0;
            bit += 1;
            if !present {
                visit(i + 1, None)?;
                continue;
            }
        }
        let field = match domain {
            9 => take_journal_text(&mut cursor, width)?,
            3 => {
                let digits = usize::from(*cursor.first()?);
                let token = cursor.split_off(..2 + digits)?;
                if token[2..].iter().any(|&digit| digit > 99) || (digits == 0 && token[1] != 0x81) {
                    return None;
                }
                token
            }
            1 | 2 | 4 | 6 | 13 | 24 => {
                let field = cursor.split_off(..width)?;
                if domain == 24 && !matches!(field, [0 | 1]) {
                    return None;
                }
                field
            }
            _ => return None,
        };
        visit(i + 1, Some(field))?;
    }
    Some(cursor)
}
