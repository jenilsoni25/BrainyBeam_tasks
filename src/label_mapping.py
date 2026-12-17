"""Load and validate the project's NSL-KDD attack-family mapping."""

from pathlib import Path
import pandas as pd

MAPPING_PATH = Path(__file__).resolve().parents[1] / "docs" / "attack_mapping.csv"
REQUIRED_COLUMNS = {"attack_name", "attack_family", "binary_label", "description"}
ALLOWED_FAMILIES = {"Normal", "DoS", "Probe", "R2L", "U2R"}


def load_attack_mapping(path: Path = MAPPING_PATH) -> dict[str, str]:
    if not path.exists():
        raise FileNotFoundError(f"Attack mapping file not found: {path}")

    mapping_frame = pd.read_csv(path, dtype="string", keep_default_na=False)
    missing_columns = REQUIRED_COLUMNS - set(mapping_frame.columns)
    if missing_columns:
        raise ValueError(f"Mapping file is missing columns: {sorted(missing_columns)}")

    mapping_frame = mapping_frame[list(sorted(REQUIRED_COLUMNS))].copy()
    for column in REQUIRED_COLUMNS:
        mapping_frame[column] = mapping_frame[column].str.strip()

    for column in REQUIRED_COLUMNS:
        if (mapping_frame[column] == "").any():
            rows = (mapping_frame.index[mapping_frame[column] == ""] + 2).tolist()
            raise ValueError(f"Blank value(s) in mapping column '{column}', CSV row(s): {rows}")

    mapping_frame["attack_name"] = (
        mapping_frame["attack_name"].str.lower().str.rstrip(".")
    )
    duplicates = sorted(
        mapping_frame.loc[mapping_frame["attack_name"].duplicated(keep=False), "attack_name"].unique().tolist()
    )
    if duplicates:
        raise ValueError(f"Duplicate attack_name entries in mapping file: {duplicates}")

    invalid_families = sorted(set(mapping_frame["attack_family"]) - ALLOWED_FAMILIES)
    if invalid_families:
        raise ValueError(f"Invalid attack family value(s): {invalid_families}")

    expected_binary = mapping_frame["attack_family"].map(
        lambda family: "Benign" if family == "Normal" else "Attack"
    )
    inconsistent = mapping_frame.loc[
        mapping_frame["binary_label"] != expected_binary, "attack_name"
    ].tolist()
    if inconsistent:
        raise ValueError(
            "Binary labels conflict with attack families for: "
            f"{sorted(inconsistent)}"
        )

    normal_rows = mapping_frame.loc[mapping_frame["attack_name"] == "normal"]
    if len(normal_rows) != 1 or normal_rows.iloc[0]["attack_family"] != "Normal":
        raise ValueError("The mapping must contain exactly one 'normal' -> 'Normal' entry.")

    required_families = ALLOWED_FAMILIES
    absent_families = sorted(required_families - set(mapping_frame["attack_family"]))
    if absent_families:
        raise ValueError(f"Mapping does not contain all required families: {absent_families}")

    return dict(zip(mapping_frame["attack_name"], mapping_frame["attack_family"]))


ATTACK_MAP = load_attack_mapping()
