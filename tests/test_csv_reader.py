"""Tests for local CSV reading, encoding handling, and anomaly detection."""

from __future__ import annotations

import codecs
from pathlib import Path

import pytest

from src.csv_reader import read_assessment_csv
from src.data_models import EXPECTED_CSV_COLUMNS


def _header_line() -> str:
    return ",".join(EXPECTED_CSV_COLUMNS)


def test_read_utf8_with_bom_and_multiline_quotes(tmp_path: Path) -> None:
    csv_file = tmp_path / "bom_multiline.csv"
    row_cells = [
        "  SQL Injection  ",
        "Critical",
        "https://app.example.invalid/items?id=1",
        "",
        "id",
        "10",
        "' OR 1=1 --",
        "SQL syntax error",
        "CHK-001",
        "",
        "TRK-1",
        "Line one of description.\nLine two with, comma and \"quotes\" & Unicode — αβγ.",
        "Use parameterized queries.",
        "SELECT * FROM items WHERE id = '$id'",
        "",
        "Critical",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "9.8",
        "9.8",
        "Critical",
        "CWE-89",
        "",
    ]
    quoted = ",".join('"' + c.replace('"', '""') + '"' for c in row_cells)
    content = _header_line() + "\n" + quoted + "\n"
    csv_file.write_bytes(codecs.BOM_UTF8 + content.encode("utf-8"))

    res = read_assessment_csv(csv_file)
    assert res.had_bom is True
    assert res.encoding_used == "utf-8-sig"
    assert res.missing_columns == []
    assert res.unexpected_columns == []
    assert len(res.records) == 1
    # Original surrounding whitespace preserved in raw record
    assert res.records[0].raw_values["check_name"] == "  SQL Injection  "
    assert "\n" in (res.records[0].raw_values["description"] or "")
    assert "αβγ" in (res.records[0].raw_values["description"] or "")


def test_read_cp1252_fallback_and_empty_rows(tmp_path: Path) -> None:
    csv_file = tmp_path / "cp1252.csv"
    row = ["Cross-Site Scripting", "Medium", "https://example.invalid/a"] + [""] * 19
    row[11] = "Smart quote \u201ctest\u201d em-dash \u2014."
    body = _header_line() + "\n" + ",".join(row) + "\n\n" + ("," * 21) + "\n"
    csv_file.write_bytes(body.encode("cp1252"))

    res = read_assessment_csv(csv_file)
    assert res.encoding_used == "cp1252"
    assert res.empty_rows_count == 2
    assert len(res.records) == 1
    assert any("fallback encoding" in w for w in res.read_warnings)


def test_missing_and_unexpected_columns(tmp_path: Path) -> None:
    csv_file = tmp_path / "cols.csv"
    csv_file.write_text(
        "check_name,severity,location,custom_extra_col\n"
        "Missing Header,Low,https://example.invalid/,extra_val\n",
        encoding="utf-8",
    )
    res = read_assessment_csv(csv_file)
    assert "description" in res.missing_columns
    assert "solution" in res.missing_columns
    assert res.unexpected_columns == ["custom_extra_col"]
    assert res.records[0].extra_columns == {"custom_extra_col": "extra_val"}


def test_malformed_column_count_and_empty_file(tmp_path: Path) -> None:
    empty_file = tmp_path / "empty.csv"
    empty_file.write_text("", encoding="utf-8")
    empty_res = read_assessment_csv(empty_file)
    assert empty_res.is_empty_file is True

    malformed_file = tmp_path / "malformed.csv"
    malformed_file.write_text(
        _header_line() + "\n"
        + ",".join(["Finding A", "High", "https://example.invalid/1"] + [""] * 19) + "\n"
        + "Broken,Row,OnlyThreeCols\n",
        encoding="utf-8",
    )
    mal_res = read_assessment_csv(malformed_file)
    assert len(mal_res.records) == 1
    assert len(mal_res.malformed_records) == 1
    assert mal_res.malformed_records[0].column_count_found == 3
    assert mal_res.malformed_records[0].column_count_expected == 22


def test_header_only_csv_returns_zero_records(tmp_path: Path) -> None:
    header_only = tmp_path / "header_only.csv"
    header_only.write_text(_header_line() + "\n", encoding="utf-8")
    res = read_assessment_csv(header_only)
    assert res.is_empty_file is False
    assert res.total_rows_read == 0
    assert res.records == []
