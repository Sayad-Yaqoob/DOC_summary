"""Local CSV reader with encoding resilience and structural anomaly detection.

Privacy guarantee: never logs or includes raw vulnerability payloads, URLs,
descriptions, or sensitive cell contents in warnings or exception messages.
"""

from __future__ import annotations

import codecs
import csv
import io
import sys
from pathlib import Path
from typing import Optional

from src.data_models import (
    EXPECTED_CSV_COLUMNS,
    CsvReadResult,
    MalformedCsvRecord,
    RawCsvRecord,
)

# Raise CSV field limit safely (10 MB) for long vulnerability descriptions/code snippets.
csv.field_size_limit(min(sys.maxsize, 10 * 1024 * 1024))


def _decode_bytes(raw_bytes: bytes) -> tuple[str, str, bool, list[str]]:
    """Decode CSV bytes safely using UTF-8/BOM first, then standard Windows fallbacks."""
    warnings: list[str] = []
    if raw_bytes.startswith(codecs.BOM_UTF8):
        try:
            return raw_bytes.decode("utf-8-sig"), "utf-8-sig", True, warnings
        except UnicodeDecodeError:
            warnings.append("File has UTF-8 BOM but contains non-UTF-8 byte sequences; trying fallback encoding.")

    for encoding in ("utf-8", "cp1252", "latin-1"):
        try:
            text = raw_bytes.decode(encoding)
            if encoding != "utf-8":
                warnings.append(f"Input CSV was not valid UTF-8; decoded using fallback encoding '{encoding}'.")
            return text, encoding, False, warnings
        except UnicodeDecodeError:
            continue

    # Final safe decode with replacement characters
    warnings.append("Input CSV contained undecodable bytes; decoded with replacement characters.")
    return raw_bytes.decode("utf-8", errors="replace"), "utf-8-replace", False, warnings


def read_assessment_csv(file_path: str | Path) -> CsvReadResult:
    """Read a cybersecurity assessment CSV file while preserving order and flagging anomalies."""
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"CSV input file not found: {path.name}")
    if not path.is_file():
        raise ValueError(f"CSV input path is not a file: {path.name}")

    raw_bytes = path.read_bytes()
    text, encoding_used, had_bom, warnings = _decode_bytes(raw_bytes)

    if "\x00" in text:
        warnings.append("Input CSV contained NUL bytes; NUL characters were removed prior to parsing.")
        text = text.replace("\x00", "")

    if not text.strip():
        return CsvReadResult(
            file_name=path.name,
            encoding_used=encoding_used,
            had_bom=had_bom,
            is_empty_file=True,
            read_warnings=warnings + ["CSV file is empty."],
        )

    stream = io.StringIO(text, newline="")
    reader = csv.reader(stream, delimiter=",", quotechar='"', doublequote=True)

    try:
        raw_headers = next(reader)
    except StopIteration:
        return CsvReadResult(
            file_name=path.name,
            encoding_used=encoding_used,
            had_bom=had_bom,
            is_empty_file=True,
            read_warnings=warnings + ["CSV file contains no header row."],
        )
    except csv.Error as exc:
        raise ValueError(f"Malformed CSV header structure at line {reader.line_num}: {type(exc).__name__}") from None

    # Clean BOM remnant if present in first header cell and detect whitespace in header names
    headers: list[str] = []
    seen_headers: set[str] = set()
    duplicate_headers: list[str] = []
    for idx, col in enumerate(raw_headers):
        col_clean = col.lstrip("\ufeff").strip()
        if col != col.strip():
            warnings.append(f"Header column #{idx + 1} ('{col_clean}') contained surrounding whitespace.")
        if col_clean in seen_headers:
            duplicate_headers.append(col_clean)
        seen_headers.add(col_clean)
        headers.append(col_clean)

    if duplicate_headers:
        warnings.append(f"Duplicate header column(s) detected: {', '.join(sorted(set(duplicate_headers)))}.")

    expected_set = set(EXPECTED_CSV_COLUMNS)
    header_set = set(headers)
    missing_columns = [c for c in EXPECTED_CSV_COLUMNS if c not in header_set]
    unexpected_columns = [c for c in headers if c not in expected_set]

    records: list[RawCsvRecord] = []
    malformed_records: list[MalformedCsvRecord] = []
    empty_row_numbers: list[int] = []
    total_rows_read = 0
    expected_col_count = len(headers)

    row_index = 0
    while True:
        start_line = reader.line_num + 1
        try:
            row = next(reader)
        except StopIteration:
            break
        except csv.Error as exc:
            row_index += 1
            total_rows_read += 1
            malformed_records.append(
                MalformedCsvRecord(
                    source_row_number=row_index,
                    csv_line_number=start_line,
                    column_count_found=0,
                    column_count_expected=expected_col_count,
                    reason=f"CSV syntax error ({type(exc).__name__}); parsing halted safely at line {reader.line_num}.",
                )
            )
            warnings.append(
                f"CSV syntax error encountered near line {reader.line_num}; record {row_index} flagged as malformed."
            )
            break

        row_index += 1
        total_rows_read += 1

        # Detect completely empty rows (blank line or all empty/whitespace cells)
        if len(row) == 0 or all(cell.strip() == "" for cell in row):
            empty_row_numbers.append(row_index)
            continue

        # Detect column-count mismatch (truncated or extra unquoted comma columns)
        if len(row) != expected_col_count:
            malformed_records.append(
                MalformedCsvRecord(
                    source_row_number=row_index,
                    csv_line_number=start_line,
                    column_count_found=len(row),
                    column_count_expected=expected_col_count,
                    reason=(
                        f"Column count mismatch: expected {expected_col_count} columns, "
                        f"found {len(row)} columns."
                    ),
                )
            )
            continue

        raw_values: dict[str, Optional[str]] = {}
        extra_columns: dict[str, Optional[str]] = {}

        for col_name, cell_val in zip(headers, row):
            # Preserve exact cell string (do not strip original stored value).
            val: Optional[str] = cell_val if cell_val != "" else None
            if col_name in expected_set:
                if col_name not in raw_values:
                    raw_values[col_name] = val
            else:
                extra_columns[col_name] = val

        records.append(
            RawCsvRecord(
                source_row_number=row_index,
                csv_line_number=start_line,
                raw_values=raw_values,
                extra_columns=extra_columns,
            )
        )

    return CsvReadResult(
        file_name=path.name,
        encoding_used=encoding_used,
        had_bom=had_bom,
        is_empty_file=False,
        headers=headers,
        duplicate_headers=sorted(set(duplicate_headers)),
        missing_columns=missing_columns,
        unexpected_columns=unexpected_columns,
        total_rows_read=total_rows_read,
        empty_rows_count=len(empty_row_numbers),
        empty_row_numbers=empty_row_numbers,
        records=records,
        malformed_records=malformed_records,
        read_warnings=warnings,
    )
