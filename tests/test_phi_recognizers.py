"""Tests for connectors/phi_recognizers.py — custom PHI recognizers."""

from connectors import phi_recognizers as ph
from connectors.phi_recognizers import (
    validate_icd10, validate_cpt, validate_npi_luhn,
    find_phi_in_text, has_phi, scan_files_for_phi,
    ALL_PHI_ENTITIES, ICD10Recognizer, CPTRecognizer, NPIRecognizer,
    MRNRecognizer, HealthPlanBeneficiaryRecognizer, all_recognizers,
    ENTITY_ICD10, ENTITY_CPT, ENTITY_NPI, ENTITY_MRN, ENTITY_HEALTH_PLAN,
)


# --- ICD-10 validation ---

def test_icd10_valid_codes():
    assert validate_icd10("E11.9")
    assert validate_icd10("J45.901")
    assert validate_icd10("A00")
    assert validate_icd10("S72.001A")


def test_icd10_invalid_codes():
    assert not validate_icd10("U00")     # U excluded
    assert not validate_icd10("119")
    assert not validate_icd10("E11.99999")  # too many sub-digits
    assert not validate_icd10("")
    assert not validate_icd10("XYZ")


def test_icd10_detected_in_text():
    hits = find_phi_in_text("Patient diagnosed with E11.9 and J45.901 today.")
    icd = [h for h in hits if h['entity'] == ENTITY_ICD10]
    text = "Patient diagnosed with E11.9 and J45.901 today."
    texts = {text[h['start']:h['end']] for h in icd}
    assert "E11.9" in texts
    assert "J45.901" in texts


# --- CPT validation ---

def test_cpt_valid_codes():
    assert validate_cpt("99213")
    assert validate_cpt("00100")
    assert validate_cpt("99499")
    assert validate_cpt("99500")


def test_cpt_invalid_codes():
    assert not validate_cpt("00099")
    assert not validate_cpt("99700")   # above 99607
    assert not validate_cpt("1234")    # 4-digit
    assert not validate_cpt("")
    assert not validate_cpt("abcdef")


def test_cpt_valid_edge_codes():
    assert validate_cpt("99500")       # start of home-health range
    assert validate_cpt("99607")       # end of home-health range
    assert validate_cpt("99499")       # end of category I


def test_cpt_detected_with_context():
    hits = find_phi_in_text("CPT code 99213 was billed for the office visit.")
    cpt = [h for h in hits if h['entity'] == ENTITY_CPT]
    assert any("CPT code 99213 was billed for the office visit."[h['start']:h['end']] == "99213" for h in cpt)


def test_cpt_not_detected_without_context():
    # A bare 5-digit number with no clinical context should not be flagged.
    hits = find_phi_in_text("Order 12345 shipped on Tuesday.")
    cpt = [h for h in hits if h['entity'] == ENTITY_CPT]
    assert cpt == []


# --- NPI Luhn validation ---

def test_npi_luhn_valid():
    # 1245319599 is a commonly-used valid test NPI (Luhn-correct with 80840 prefix).
    assert validate_npi_luhn("1245319599")


def test_npi_luhn_invalid_checksum():
    # Change the last digit -> should fail Luhn.
    assert not validate_npi_luhn("1245319590")


def test_npi_luhn_wrong_length():
    assert not validate_npi_luhn("12345")
    assert not validate_npi_luhn("123456789012345")
    assert not validate_npi_luhn("")


def test_npi_detected_with_context():
    hits = find_phi_in_text("Rendering NPI: 1245319599 for the claim.")
    npi = [h for h in hits if h['entity'] == ENTITY_NPI]
    assert any("Rendering NPI: 1245319599 for the claim."[h['start']:h['end']] == "1245319599" for h in npi)


def test_npi_not_detected_without_context():
    hits = find_phi_in_text("The number 1245319599 appeared in a non-clinical log.")
    npi = [h for h in hits if h['entity'] == ENTITY_NPI]
    # No provider/npi context keyword -> not flagged.
    assert npi == []


# --- MRN detection ---

def test_mrn_detected_default_pattern():
    hits = find_phi_in_text("MRN: 12345678 for the patient.")
    mrn = [h for h in hits if h['entity'] == ENTITY_MRN]
    assert any("MRN: 12345678 for the patient."[h['start']:h['end']] == "12345678" for h in mrn)


def test_mrn_custom_pattern():
    hits = find_phi_in_text("Record #A-1001-XYZ", mrn_pattern=r'\bRecord\s*#\s*([A-Z0-9-]+)\b')
    mrn = [h for h in hits if h['entity'] == ENTITY_MRN]
    assert any("Record #A-1001-XYZ"[h['start']:h['end']] == "A-1001-XYZ" for h in mrn)


# --- Health plan beneficiary ID ---

def test_health_plan_detected():
    hits = find_phi_in_text("Member ID: A123456789 on file.")
    hp = [h for h in hits if h['entity'] == ENTITY_HEALTH_PLAN]
    assert any("Member ID: A123456789 on file."[h['start']:h['end']] == "A123456789" for h in hp)


# --- Aggregation ---

def test_find_phi_returns_all_entity_types_in_clinical_text():
    text = (
        "Patient MRN: 12345678. NPI: 1245319599. Diagnosis E11.9. "
        "CPT 99213 billed. Member ID: B987654321."
    )
    hits = find_phi_in_text(text)
    entities = {h['entity'] for h in hits}
    assert ENTITY_MRN in entities
    assert ENTITY_NPI in entities
    assert ENTITY_ICD10 in entities
    assert ENTITY_CPT in entities
    assert ENTITY_HEALTH_PLAN in entities


def test_has_phi_true_and_false():
    found, ev = has_phi("MRN: 12345678")
    assert found is True
    assert any("MEDICAL_RECORD" in e for e in ev)
    found, ev = has_phi("No PHI here, just a plain sentence.")
    assert found is False
    assert ev == []


def test_find_phi_empty_text():
    assert find_phi_in_text("") == []


def test_scan_files_for_phi():
    files = {
        "config/patient.json": '{"mrn": "MRN: 12345678", "dx": "E11.9"}',
        "README.md": "No identifiers here.",
    }
    evidence = scan_files_for_phi(files)
    assert any("file 1" in e for e in evidence)
    assert all("patient.json" not in e and "12345678" not in e for e in evidence)
    assert any("MEDICAL_RECORD" in e or "ICD10_CODE" in e for e in evidence)


def test_all_phi_entities_listed():
    assert set(ALL_PHI_ENTITIES) == {
        ENTITY_ICD10, ENTITY_CPT, ENTITY_NPI, ENTITY_MRN, ENTITY_HEALTH_PLAN,
    }


# --- Recognizer class instantiation (works with or without Presidio) ---

def _supported_entity(rec):
    return getattr(rec, 'supported_entity', None) or (
        rec.supported_entities[0] if hasattr(rec, 'supported_entities') and rec.supported_entities else None)


def test_recognizer_classes_instantiate():
    for rec in all_recognizers():
        assert rec.name
        assert _supported_entity(rec) in ALL_PHI_ENTITIES


def test_recognizer_classes_have_expected_entities():
    assert _supported_entity(ICD10Recognizer()) == ENTITY_ICD10
    assert _supported_entity(CPTRecognizer()) == ENTITY_CPT
    assert _supported_entity(NPIRecognizer()) == ENTITY_NPI
    assert _supported_entity(MRNRecognizer()) == ENTITY_MRN
    assert _supported_entity(HealthPlanBeneficiaryRecognizer()) == ENTITY_HEALTH_PLAN
