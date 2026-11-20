//! Version 1 local batch tables. The caller supplies one immutable buffer and
//! selects either comma or tab delimiters. The exact header is `recipient_root`,
//! `asset_id`, `amount`, in that order. Text uses UTF-8 without a BOM and LF or
//! CRLF line endings. A complete final row may omit its line ending. Quoting,
//! multiline cells, extra columns, blank lines and repeated headers are refused.
//! Cells are borrowed verbatim, including spaces and empty values. The native
//! preview owner resolves their identity, asset, precision and context.

use std::fmt;

/// Import bounds for private local DATA, independent of payment capacity.
/// The document cap matches the draft byte budget. The row cap bounds preview
/// work and the field cap allows editable errors beyond a valid 64-byte value.
pub const MAX_IMPORT_BYTES: usize = 64 * 1024;
pub const MAX_IMPORT_ROWS: usize = crate::send_planning::MAX_BATCH_SEND_LEGS;
pub const MAX_IMPORT_FIELD_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportDialect {
    Csv,
    Tsv,
}

/// Structural refusals carry only safe file coordinates, never cell contents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ImportError {
    #[error("import document exceeds the byte limit")]
    DocumentTooLarge,
    #[error("import document contains malformed UTF-8")]
    InvalidUtf8,
    #[error("import document starts with a UTF-8 byte order mark")]
    Utf8Bom,
    #[error("import document is missing its header")]
    MissingHeader,
    #[error("import header must contain recipient_root, asset_id and amount in order")]
    InvalidHeader,
    #[error("import document contains no data rows")]
    MissingRows,
    #[error("repeated import header on row {row}")]
    RepeatedHeader { row: usize },
    #[error("unsupported quotation on import row {row}")]
    UnsupportedQuoting { row: usize },
    #[error("invalid line ending on import row {row}")]
    InvalidLineEnding { row: usize },
    #[error("expected exactly three fields on import row {row}")]
    WrongFieldCount { row: usize },
    #[error("import row {row} exceeds the row limit")]
    TooManyRows { row: usize },
    #[error("import field {column} on row {row} exceeds the field byte limit")]
    FieldTooLarge { row: usize, column: usize },
}

/// Exact, private cell text from the caller's immutable document.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ImportRow<'a> {
    /// One-based source line, including the header on line one.
    pub source_row: usize,
    pub recipient_root: &'a str,
    pub asset_id: &'a str,
    pub amount: &'a str,
}

impl fmt::Debug for ImportRow<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportRow")
            .field("source_row", &self.source_row)
            .finish_non_exhaustive()
    }
}

/// Returns every source row on success, or one whole-document refusal.
pub fn parse_import(
    dialect: ImportDialect,
    bytes: &[u8],
) -> std::result::Result<Vec<ImportRow<'_>>, ImportError> {
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err(ImportError::DocumentTooLarge);
    }
    let document = std::str::from_utf8(bytes).map_err(|_| ImportError::InvalidUtf8)?;
    if document.starts_with('\u{feff}') {
        return Err(ImportError::Utf8Bom);
    }
    let (delimiter, header) = match dialect {
        ImportDialect::Csv => (',', "recipient_root,asset_id,amount"),
        ImportDialect::Tsv => ('\t', "recipient_root\tasset_id\tamount"),
    };
    let mut lines = document.split_inclusive('\n');
    let first = lines.next().ok_or(ImportError::MissingHeader)?;
    if line_text(first, 1)? != header {
        return Err(ImportError::InvalidHeader);
    }

    let mut rows = Vec::new();
    for (index, line) in lines.enumerate() {
        let row = index + 2;
        if rows.len() == MAX_IMPORT_ROWS {
            return Err(ImportError::TooManyRows { row });
        }
        let line = line_text(line, row)?;
        if line == header {
            return Err(ImportError::RepeatedHeader { row });
        }
        let mut fields = line.split(delimiter);
        let (Some(recipient_root), Some(asset_id), Some(amount), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(ImportError::WrongFieldCount { row });
        };
        for (index, value) in [recipient_root, asset_id, amount].iter().enumerate() {
            if value.len() > MAX_IMPORT_FIELD_BYTES {
                return Err(ImportError::FieldTooLarge {
                    row,
                    column: index + 1,
                });
            }
        }
        rows.push(ImportRow {
            source_row: row,
            recipient_root,
            asset_id,
            amount,
        });
    }
    if rows.is_empty() {
        return Err(ImportError::MissingRows);
    }
    Ok(rows)
}

fn line_text(line: &str, row: usize) -> std::result::Result<&str, ImportError> {
    let line = match line.strip_suffix('\n') {
        Some(line) => line.strip_suffix('\r').unwrap_or(line),
        None => line,
    };
    if line.contains('\r') {
        return Err(ImportError::InvalidLineEnding { row });
    }
    if line.contains('"') {
        return Err(ImportError::UnsupportedQuoting { row });
    }
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CSV_HEADER: &str = "recipient_root,asset_id,amount\n";

    #[test]
    fn csv_and_tsv_retain_exact_cells_and_row_numbers() {
        for (dialect, bytes) in [
            (
                ImportDialect::Csv,
                &b"recipient_root,asset_id,amount\r\n root ,asset,01.00\r\n,asset,\nlast,asset,0"[..],
            ),
            (
                ImportDialect::Tsv,
                &b"recipient_root\tasset_id\tamount\n root \tasset\t01.00\n\tasset\t\r\nlast\tasset\t0"[..],
            ),
        ] {
            let rows = parse_import(dialect, bytes).unwrap();
            assert_eq!(rows.len(), 3);
            assert_eq!(rows[0].source_row, 2);
            assert_eq!(rows[0].recipient_root, " root ");
            assert_eq!(rows[0].asset_id, "asset");
            assert_eq!(rows[0].amount, "01.00");
            assert_eq!(rows[1].source_row, 3);
            assert!(rows[1].recipient_root.is_empty());
            assert!(rows[1].amount.is_empty());
            assert_eq!(rows[2].source_row, 4);
            assert_eq!(rows[2].amount, "0");
            let debug = format!("{:?}", rows[0]);
            assert!(!debug.contains(" root "));
            assert!(!debug.contains("01.00"));
        }
    }

    #[test]
    fn refuses_broken_or_unsupported_documents_whole() {
        use ImportError::*;

        for (tail, err) in [
            ("", MissingRows),
            ("r,a,1\nr,a", WrongFieldCount { row: 3 }),
            ("r,a,1\nr,a,1,x", WrongFieldCount { row: 3 }),
            ("r,a,1\nr,em,bedded,1", WrongFieldCount { row: 3 }),
            ("r,a,1\n\n", WrongFieldCount { row: 3 }),
            ("r,a,1\r", InvalidLineEnding { row: 2 }),
            ("r,a,1\n\"r\",a,1", UnsupportedQuoting { row: 3 }),
            ("r,a,1\n\"r,a,1", UnsupportedQuoting { row: 3 }),
            ("\"r\nr\",a,1", UnsupportedQuoting { row: 2 }),
            (CSV_HEADER, RepeatedHeader { row: 2 }),
        ] {
            let document = format!("{CSV_HEADER}{tail}");
            assert_eq!(
                parse_import(ImportDialect::Csv, document.as_bytes()),
                Err(err)
            );
        }
        for (document, err) in [
            ("", MissingHeader),
            ("r,a,1", InvalidHeader),
            ("recipient_root,asset_id,amount,network", InvalidHeader),
            ("recipient_root\tasset_id\tamount", InvalidHeader),
        ] {
            assert_eq!(
                parse_import(ImportDialect::Csv, document.as_bytes()),
                Err(err)
            );
        }
        let tsv = b"recipient_root\tasset_id\tamount\nr\tem\tbedded\t1";
        assert_eq!(
            parse_import(ImportDialect::Tsv, tsv),
            Err(WrongFieldCount { row: 2 })
        );
    }

    #[test]
    fn checks_encoding_and_every_resource_bound() {
        use ImportError::*;

        let text = format!("{CSV_HEADER}é,asset,=1+2");
        let rows = parse_import(ImportDialect::Csv, text.as_bytes()).unwrap();
        assert_eq!(rows[0].recipient_root, "é");
        assert_eq!(rows[0].amount, "=1+2");
        let bom = format!("\u{feff}{text}");
        assert_eq!(
            parse_import(ImportDialect::Csv, bom.as_bytes()),
            Err(Utf8Bom)
        );
        let malformed = [CSV_HEADER.as_bytes(), b"r,a,\xff"].concat();
        assert_eq!(
            parse_import(ImportDialect::Csv, &malformed),
            Err(InvalidUtf8)
        );

        let large = vec![0xff; MAX_IMPORT_BYTES + 1];
        assert_eq!(
            parse_import(ImportDialect::Csv, &large),
            Err(DocumentTooLarge)
        );
        let cell = "é".repeat(MAX_IMPORT_FIELD_BYTES / 2);
        let full = format!("{CSV_HEADER}{cell},asset,1");
        assert!(parse_import(ImportDialect::Csv, full.as_bytes()).is_ok());
        let over_field = format!("{CSV_HEADER}{cell}x,asset,1");
        assert_eq!(
            parse_import(ImportDialect::Csv, over_field.as_bytes()),
            Err(FieldTooLarge { row: 2, column: 1 })
        );

        let mut full = format!("{CSV_HEADER}{}", "r,a,1\n".repeat(MAX_IMPORT_ROWS));
        assert_eq!(
            parse_import(ImportDialect::Csv, full.as_bytes())
                .unwrap()
                .len(),
            MAX_IMPORT_ROWS
        );
        full.push_str("r,a,1");
        assert_eq!(
            parse_import(ImportDialect::Csv, full.as_bytes()),
            Err(TooManyRows {
                row: MAX_IMPORT_ROWS + 2
            })
        );
    }
}
