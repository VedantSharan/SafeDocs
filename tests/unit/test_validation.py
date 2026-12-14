"""Input validation helpers used by the document endpoints (no database needed)."""

import pytest

from safedocs.routes import _as_bool, _normalize_confidentiality, _positive_int, _validated_document_fields


@pytest.mark.parametrize(
    ("value", "expected"),
    [(True, True), ("yes", True), ("1", True), (1, True), ("off", False), ("", False), (None, False), (0, False)],
)
def test_as_bool(value, expected):
    assert _as_bool(value) is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("Level III", "Confidentiality Level III"),
        ("Confidentiality Level X", "Confidentiality Level X"),
        ("  Level I ", "Confidentiality Level I"),
        ("Level XI", None),
        ("Top Secret", None),
        (None, None),
    ],
)
def test_confidentiality_levels_are_normalized_or_rejected(value, expected):
    assert _normalize_confidentiality(value) == expected


@pytest.mark.parametrize("value", [0, -3, "abc", None, True, 1.5j])
def test_positive_int_rejects_bad_values(value):
    with pytest.raises(ValueError):
        _positive_int(value, "DocSize")


def test_positive_int_accepts_numeric_strings():
    assert _positive_int("42", "DocSize") == 42


def test_document_fields_use_defaults_for_new_documents():
    fields = _validated_document_fields({"DocName": "  Report.pdf "})
    assert fields == {
        "DocName": "Report.pdf",
        "DocSize": 1024,
        "NumberOfPages": 1,
        "ConfidentialityLevel": "Confidentiality Level I",
    }


def test_document_fields_fall_back_to_current_values_on_update():
    current = {"DocName": "A.pdf", "DocSize": 10, "NumberOfPages": 2, "ConfidentialityLevel": "Confidentiality Level V"}
    assert _validated_document_fields({"NumberOfPages": 3}, current)["NumberOfPages"] == 3
    assert _validated_document_fields({}, current)["DocName"] == "A.pdf"


@pytest.mark.parametrize("name", ["", "   ", "x" * 256])
def test_document_name_must_be_present_and_bounded(name):
    with pytest.raises(ValueError):
        _validated_document_fields({"DocName": name})
