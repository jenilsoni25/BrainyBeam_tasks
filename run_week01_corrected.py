"""
Week 01: NSL-KDD acquisition, verification, label mapping and reporting.
Run from the project root:
    python run_week01_corrected.py

This script:
- Downloads the supplied KDDTrain+ and KDDTest+ partitions.
- Verifies pinned MD5 checksums and expected record counts.
- Preserves the provided train/test split (no random re-splitting).
- Validates the original 43-column structure (41 features + attack + difficulty).
- Derives attack_family and binary_label as additional columns.
- Produces data-quality, class-distribution, feature-inventory and metadata reports.

Important provenance:
- KDDTrain+ is downloaded from the Zenodo-hosted mirror configured below.
- KDDTest+ is downloaded from the GitHub mirror configured below.
- The test MD5 is pinned locally in this script; it is not claimed to be a
  checksum published by Zenodo or GitHub.
"""

from pathlib import Path
import hashlib
import json
import sys
from datetime import datetime, timezone

import pandas as pd
import requests


ROOT = Path(__file__).resolve().parent
RAW = ROOT / "data" / "raw"
PROCESSED = ROOT / "data" / "processed"
REPORTS = ROOT / "reports"
DOCS = ROOT / "docs"

for directory in (RAW, PROCESSED, REPORTS, DOCS):
    directory.mkdir(parents=True, exist_ok=True)


FILES = {
    "KDDTrain+.txt": {
        "url": "https://zenodo.org/records/17424143/files/KDDTrain%2B.txt?download=1",
        "md5": "120b13c9092ab72d4902f2079143cc2c",
        "expected_rows": 125973,
        "delimiter": "\t",
        "source": "Zenodo-hosted mirror",
    },
    "KDDTest+.txt": {
        "url": "https://raw.githubusercontent.com/jmnwong/NSL-KDD-Dataset/master/KDDTest%2B.txt",
        "md5": "7c6d1b1af246690766394920d6b4c751",
        "expected_rows": 22544,
        "delimiter": ",",
        "source": "GitHub mirror (jmnwong/NSL-KDD-Dataset)",
    },
}

FEATURES = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins",
    "logged_in", "num_compromised", "root_shell", "su_attempted",
    "num_root", "num_file_creations", "num_shells", "num_access_files",
    "num_outbound_cmds", "is_host_login", "is_guest_login", "count",
    "srv_count", "serror_rate", "srv_serror_rate", "rerror_rate",
    "srv_rerror_rate", "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate",
    "dst_host_count", "dst_host_srv_count", "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
    "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
]

COLUMN_NAMES = FEATURES + ["attack_name", "difficulty_level"]
assert len(FEATURES) == 41
assert len(COLUMN_NAMES) == 43


# Conventional NSL-KDD / KDD Cup attack-family grouping.
# Review this mapping with the project mentor and cite the taxonomy used in
# the final report. The dataset itself supplies attack names, not family labels.
ATTACK_MAP = {
    "normal": "Normal",

    # Denial of Service (DoS)
    "back": "DoS",
    "land": "DoS",
    "neptune": "DoS",
    "pod": "DoS",
    "smurf": "DoS",
    "teardrop": "DoS",
    "mailbomb": "DoS",
    "apache2": "DoS",
    "processtable": "DoS",
    "udpstorm": "DoS",

    # Probe
    "ipsweep": "Probe",
    "nmap": "Probe",
    "portsweep": "Probe",
    "satan": "Probe",
    "mscan": "Probe",
    "saint": "Probe",

    # Remote-to-Local (R2L)
    "ftp_write": "R2L",
    "guess_passwd": "R2L",
    "imap": "R2L",
    "multihop": "R2L",
    "phf": "R2L",
    "spy": "R2L",
    "warezclient": "R2L",
    "warezmaster": "R2L",
    "sendmail": "R2L",
    "named": "R2L",
    "snmpgetattack": "R2L",
    "snmpguess": "R2L",
    "xlock": "R2L",
    "xsnoop": "R2L",
    "httptunnel": "U2R",
    "worm": "R2L",

    # User-to-Root (U2R)
    "buffer_overflow": "U2R",
    "loadmodule": "U2R",
    "perl": "U2R",
    "rootkit": "U2R",
    "sqlattack": "U2R",
    "xterm": "U2R",
    "ps": "U2R",
}

CATEGORICAL_FEATURES = {"protocol_type", "service", "flag"}
BINARY_FEATURES = {
    "land", "logged_in", "root_shell", "is_host_login", "is_guest_login"
}
RATE_FEATURES = {
    "serror_rate", "srv_serror_rate", "rerror_rate", "srv_rerror_rate",
    "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
}
INTEGER_FEATURES = set(FEATURES) - CATEGORICAL_FEATURES - RATE_FEATURES


def md5_file(path: Path) -> str:
    digest = hashlib.md5()
    with path.open("rb") as file_handle:
        for chunk in iter(lambda: file_handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download_file(filename: str, info: dict) -> Path:
    destination = RAW / filename

    if destination.exists():
        actual = md5_file(destination)
        if actual == info["md5"]:
            print(f"[OK] Existing file checksum verified: {filename}")
            return destination
        print(f"[WARN] Checksum mismatch; downloading again: {filename}")
        destination.unlink()

    print(f"[DOWNLOAD] {filename}")
    response = requests.get(info["url"], stream=True, timeout=(30, 180))
    response.raise_for_status()

    temp_path = destination.with_suffix(destination.suffix + ".part")
    try:
        with temp_path.open("wb") as file_handle:
            for chunk in response.iter_content(chunk_size=1024 * 1024):
                if chunk:
                    file_handle.write(chunk)

        actual = md5_file(temp_path)
        if actual != info["md5"]:
            raise ValueError(
                f"Checksum mismatch for {filename}: expected {info['md5']}, "
                f"received {actual}. The file was not accepted."
            )
        temp_path.replace(destination)
    except Exception:
        temp_path.unlink(missing_ok=True)
        raise

    print(f"[OK] Downloaded and checksum verified: {filename}")
    return destination


def load_dataset(path: Path) -> pd.DataFrame:
    if path.name not in FILES:
        raise ValueError(f"Unknown dataset file: {path.name}")

    delimiter = FILES[path.name]["delimiter"]
    frame = pd.read_csv(
        path,
        sep=delimiter,
        header=None,
        names=COLUMN_NAMES,
        dtype={"protocol_type": "string", "service": "string", "flag": "string",
               "attack_name": "string"},
    )

    if frame.shape[1] != 43:
        raise ValueError(
            f"{path.name}: expected 43 original columns, got {frame.shape[1]}"
        )

    if len(frame) != FILES[path.name]["expected_rows"]:
        raise ValueError(
            f"{path.name}: expected {FILES[path.name]['expected_rows']} rows, "
            f"got {len(frame)}"
        )

    frame["attack_name"] = (
        frame["attack_name"].str.strip().str.lower().str.rstrip(".")
    )
    if frame["attack_name"].isna().any():
        raise ValueError(f"{path.name}: missing attack_name values")

    frame["attack_family"] = frame["attack_name"].map(ATTACK_MAP)
    unknown = sorted(
        frame.loc[frame["attack_family"].isna(), "attack_name"].unique().tolist()
    )
    if unknown:
        raise ValueError(f"Unmapped attack labels in {path.name}: {unknown}")

    frame["binary_label"] = frame["attack_family"].map(
        lambda family: "Normal" if family == "Normal" else "Attack"
    )
    return frame


def build_quality_report(splits: dict[str, pd.DataFrame]) -> pd.DataFrame:
    rows = []
    for split_name, frame in splits.items():
        original = frame[COLUMN_NAMES]
        numeric = original[sorted(INTEGER_FEATURES | RATE_FEATURES)].apply(
            pd.to_numeric, errors="coerce"
        )

        invalid_numeric_cells = int(numeric.isna().sum().sum())
        infinite_numeric_cells = int(
            numeric.isin([float("inf"), float("-inf")]).sum().sum()
        )

        out_of_range_rate_cells = 0
        for column in RATE_FEATURES:
            out_of_range_rate_cells += int(
                ((numeric[column] < 0) | (numeric[column] > 1)).sum()
            )

        invalid_binary_cells = 0
        for column in BINARY_FEATURES:
            invalid_binary_cells += int(
                (~numeric[column].isin([0, 1])).sum()
            )

        rows.append({
            "split": split_name,
            "rows": len(frame),
            "original_source_columns": len(COLUMN_NAMES),
            "network_features": len(FEATURES),
            "processed_columns": len(frame.columns),
            "missing_cells_all_processed_columns": int(frame.isna().sum().sum()),
            "duplicate_full_processed_rows": int(frame.duplicated().sum()),
            "unique_attack_names": int(frame["attack_name"].nunique()),
            "unique_attack_families": int(frame["attack_family"].nunique()),
            "invalid_or_non_numeric_numeric_feature_cells": invalid_numeric_cells,
            "infinite_numeric_feature_cells": infinite_numeric_cells,
            "rate_feature_cells_outside_0_to_1": out_of_range_rate_cells,
            "binary_feature_cells_not_0_or_1": invalid_binary_cells,
        })

    return pd.DataFrame(rows)


def save_feature_inventory() -> None:
    rows = []
    for feature in FEATURES:
        if feature in CATEGORICAL_FEATURES:
            kind = "Categorical"
        elif feature in BINARY_FEATURES:
            kind = "Binary"
        elif feature in RATE_FEATURES:
            kind = "Numeric rate (expected 0-1)"
        else:
            kind = "Numeric count/value"

        rows.append({
            "feature": feature,
            "data_type_group": kind,
            "available_in_train_and_test": "Yes",
            "description": (
                "Feature name and broad type recorded for inventory; consult "
                "the dataset documentation for the formal definition."
            ),
        })

    pd.DataFrame(rows).to_csv(REPORTS / "feature_inventory.csv", index=False)


def main() -> None:
    print("=== WEEK 01: NSL-KDD ACQUISITION & VERIFICATION ===")
    paths = {
        filename: download_file(filename, info)
        for filename, info in FILES.items()
    }

    train = load_dataset(paths["KDDTrain+.txt"])
    test = load_dataset(paths["KDDTest+.txt"])
    splits = {"train": train, "test": test}

    # Explicitly preserve and verify the provided train/test partitions.
    for split_name, frame in splits.items():
        if len(frame.columns) != 45:
            raise AssertionError(
                f"{split_name}: expected 45 processed columns, got {len(frame.columns)}"
            )
        if frame.shape[1] - 2 != 43:
            raise AssertionError(
                f"{split_name}: expected 43 original source columns"
            )

    print("[OK] Original train/test partitions and dimensions verified.")

    # Save verified processed files. No scaling, oversampling or re-splitting.
    train.to_csv(PROCESSED / "train_verified.csv", index=False)
    test.to_csv(PROCESSED / "test_verified.csv", index=False)

    for split_name, frame in splits.items():
        (
            frame["attack_family"].value_counts()
            .rename_axis("attack_family").reset_index(name="records")
            .to_csv(REPORTS / f"{split_name}_family_distribution.csv", index=False)
        )
        (
            frame["attack_name"].value_counts()
            .rename_axis("attack_name").reset_index(name="records")
            .to_csv(REPORTS / f"{split_name}_attack_name_distribution.csv", index=False)
        )

    train_attack_names = set(train["attack_name"].unique()) - {"normal"}
    test_attack_names = set(test["attack_name"].unique()) - {"normal"}
    unseen_test_attacks = sorted(test_attack_names - train_attack_names)

    build_quality_report(splits).to_csv(
        REPORTS / "data_quality_summary.csv", index=False
    )
    pd.DataFrame({
        "test_attack_not_seen_in_train": unseen_test_attacks
    }).to_csv(REPORTS / "unseen_test_attacks.csv", index=False)

    mapping_rows = [
        {
            "attack_name": attack_name,
            "attack_family": family,
            "binary_label": "Normal" if family == "Normal" else "Attack",
            "mapping_note": "Project mapping; verify taxonomy citation/mentor convention.",
        }
        for attack_name, family in sorted(ATTACK_MAP.items())
    ]
    pd.DataFrame(mapping_rows).to_csv(
        REPORTS / "attack_family_mapping.csv", index=False
    )
    save_feature_inventory()

    metadata = {
        "dataset": "NSL-KDD",
        "source_note": (
            "KDDTrain+ was downloaded from a Zenodo-hosted mirror. "
            "KDDTest+ was downloaded from the jmnwong GitHub repository. "
            "The original NSL-KDD dataset documentation is hosted by UNB."
        ),
        "files": {
            filename: {
                "url": info["url"],
                "source": info["source"],
                "delimiter": "TAB" if info["delimiter"] == "\t" else "COMMA",
                "expected_rows": info["expected_rows"],
                "expected_md5": info["md5"],
                "observed_md5": md5_file(paths[filename]),
                "checksum_note": (
                    "Pinned project checksum. For KDDTest+, this checksum was "
                    "calculated locally and is not claimed to be source-published."
                    if filename == "KDDTest+.txt"
                    else "Checksum configured for the Zenodo-hosted mirror."
                ),
            }
            for filename, info in FILES.items()
        },
        "train_records": len(train),
        "test_records": len(test),
        "network_features": len(FEATURES),
        "original_source_columns": len(COLUMN_NAMES),
        "processed_columns": len(train.columns),
        "split_protocol": (
            "Preserve the supplied KDDTrain+ and KDDTest+ partitions. "
            "Do not randomly recombine or split them for the primary evaluation."
        ),
        "label_protocol": (
            "Keep the original attack_name and difficulty_level; derive "
            "attack_family and binary_label as additional project columns."
        ),
        "attack_family_mapping_note": (
            "Family labels are derived using ATTACK_MAP in src/label_mapping.py. "
            "The NSL-KDD files provide attack names; family mapping is a "
            "project-derived convention and must be cited/approved."
        ),
        "unseen_test_attack_names": unseen_test_attacks,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "md5_note": (
            "MD5 is used as a file identity/integrity check, not as a modern "
            "cryptographic security guarantee."
        ),
    }
    (REPORTS / "dataset_metadata.json").write_text(
        json.dumps(metadata, indent=2), encoding="utf-8"
    )

    print("\n=== VERIFICATION SUMMARY ===")
    print(f"Training records : {len(train):,}")
    print(f"Testing records  : {len(test):,}")
    print(f"Network features : {len(FEATURES)}")
    print(f"Original columns : {len(COLUMN_NAMES)}")
    print(f"Processed columns: {len(train.columns)}")
    print("\nTraining family distribution:")
    print(train["attack_family"].value_counts().to_string())
    print("\nTesting family distribution:")
    print(test["attack_family"].value_counts().to_string())
    print("\nUnseen test attack names:")
    print(unseen_test_attacks)
    print("\n[COMPLETE] Reports and processed CSVs saved.")
    print("Review the mapping convention and quality report before submission.")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"\n[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)
