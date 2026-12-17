"""Week 01: NSL-KDD acquisition, verification, label mapping and reporting.

Run from the project root:
    python run_week01_corrected.py

The script preserves the supplied train/test partitions, validates the source
files and derived labels, and stops if a required quality or distribution check
fails. It does not train a model or randomly split/recombine the datasets.
"""

from pathlib import Path
import hashlib
import json
import sys
from datetime import datetime, timezone

import pandas as pd
import requests

from src.label_mapping import ATTACK_MAP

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
NUMERIC_FEATURES = sorted(INTEGER_FEATURES | RATE_FEATURES)

# Explicitly selected conventional family taxonomy. These expected counts are
# validation targets for this exact KDDTrain+/KDDTest+ pair and this taxonomy.
EXPECTED_FAMILY_COUNTS = {
    "train": {"Normal": 67343, "DoS": 45927, "Probe": 11656, "R2L": 995, "U2R": 52},
    "test": {"Normal": 9711, "DoS": 7460, "Probe": 2421, "R2L": 2885, "U2R": 67},
}


def md5_file(path: Path) -> str:
    digest = hashlib.md5()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download_file(filename: str, info: dict) -> Path:
    destination = RAW / filename
    if destination.exists() and md5_file(destination) == info["md5"]:
        print(f"[OK] Existing file checksum verified: {filename}")
        return destination

    if destination.exists():
        print(f"[WARN] Existing checksum mismatch; replacing file: {filename}")

    temp_path = destination.with_suffix(destination.suffix + ".part")
    print(f"[DOWNLOAD] {filename}")
    try:
        response = requests.get(info["url"], stream=True, timeout=(30, 180))
        response.raise_for_status()
        with temp_path.open("wb") as handle:
            for chunk in response.iter_content(chunk_size=1024 * 1024):
                if chunk:
                    handle.write(chunk)

        observed = md5_file(temp_path)
        if observed != info["md5"]:
            raise ValueError(
                f"Checksum mismatch for {filename}: expected {info['md5']}, "
                f"received {observed}. The downloaded file was rejected."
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

    frame = pd.read_csv(
        path,
        sep=FILES[path.name]["delimiter"],
        header=None,
        names=COLUMN_NAMES,
        dtype={
            "protocol_type": "string", "service": "string", "flag": "string",
            "attack_name": "string",
        },
    )

    if frame.shape[1] != 43:
        raise ValueError(f"{path.name}: expected 43 source columns, got {frame.shape[1]}")
    if len(frame) != FILES[path.name]["expected_rows"]:
        raise ValueError(
            f"{path.name}: expected {FILES[path.name]['expected_rows']} rows, got {len(frame)}"
        )

    frame["attack_name"] = frame["attack_name"].str.strip().str.lower().str.rstrip(".")
    if frame["attack_name"].isna().any() or (frame["attack_name"] == "").any():
        raise ValueError(f"{path.name}: missing or blank attack_name values")

    frame["attack_family"] = frame["attack_name"].map(ATTACK_MAP)
    unknown = sorted(frame.loc[frame["attack_family"].isna(), "attack_name"].unique().tolist())
    if unknown:
        raise ValueError(f"Unmapped attack labels in {path.name}: {unknown}")

    frame["binary_label"] = frame["attack_family"].map(
        lambda family: "Benign" if family == "Normal" else "Attack"
    )
    return frame


def build_quality_report(splits: dict[str, pd.DataFrame]) -> pd.DataFrame:
    rows = []
    for split_name, frame in splits.items():
        numeric = frame[NUMERIC_FEATURES].apply(pd.to_numeric, errors="coerce")
        invalid_numeric = int(numeric.isna().sum().sum())
        infinite_numeric = int(numeric.isin([float("inf"), float("-inf")]).sum().sum())
        negative_numeric = int((numeric[sorted(INTEGER_FEATURES)] < 0).sum().sum())
        fractional_integer = int(
            (numeric[sorted(INTEGER_FEATURES)] % 1 != 0).sum().sum()
        )
        out_of_range_rates = sum(
            int(((numeric[column] < 0) | (numeric[column] > 1)).sum())
            for column in RATE_FEATURES
        )
        invalid_binary = sum(
            int((~numeric[column].isin([0, 1])).sum()) for column in BINARY_FEATURES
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
            "invalid_or_non_numeric_numeric_feature_cells": invalid_numeric,
            "infinite_numeric_feature_cells": infinite_numeric,
            "negative_integer_feature_cells": negative_numeric,
            "fractional_integer_feature_cells": fractional_integer,
            "rate_feature_cells_outside_0_to_1": out_of_range_rates,
            "binary_feature_cells_not_0_or_1": invalid_binary,
        })

    return pd.DataFrame(rows)


def validate_quality_report(report: pd.DataFrame) -> None:
    zero_required = [
        "missing_cells_all_processed_columns",
        "duplicate_full_processed_rows",
        "invalid_or_non_numeric_numeric_feature_cells",
        "infinite_numeric_feature_cells",
        "negative_integer_feature_cells",
        "fractional_integer_feature_cells",
        "rate_feature_cells_outside_0_to_1",
        "binary_feature_cells_not_0_or_1",
    ]
    failures = []
    for _, row in report.iterrows():
        for column in zero_required:
            if int(row[column]) != 0:
                failures.append(f"{row['split']}: {column}={int(row[column])}")
    if failures:
        raise ValueError("Data-quality validation failed:\n- " + "\n- ".join(failures))


def validate_family_distribution(split_name: str, frame: pd.DataFrame) -> None:
    observed = frame["attack_family"].value_counts().to_dict()
    expected = EXPECTED_FAMILY_COUNTS[split_name]
    observed_all = {family: int(observed.get(family, 0)) for family in expected}
    if observed_all != expected:
        raise ValueError(
            f"{split_name} attack-family distribution does not match the selected "
            f"taxonomy. Expected {expected}; observed {observed_all}. "
            "Review docs/attack_mapping.csv and the source files before proceeding."
        )


def save_feature_inventory() -> None:
    rows = []
    for feature in FEATURES:
        if feature in CATEGORICAL_FEATURES:
            kind = "Categorical"
        elif feature in BINARY_FEATURES:
            kind = "Binary"
        elif feature in RATE_FEATURES:
            kind = "Numeric rate (0-1)"
        else:
            kind = "Numeric count/value"
        rows.append({
            "feature": feature,
            "data_type_group": kind,
            "available_in_train": "Yes",
            "available_in_test": "Yes",
            "eligible_as_model_input_candidate": "Yes",
            "description": "Refer to the NSL-KDD feature documentation for the formal definition.",
        })
    pd.DataFrame(rows).to_csv(REPORTS / "feature_inventory.csv", index=False)


def main() -> None:
    if len(FEATURES) != 41 or len(COLUMN_NAMES) != 43:
        raise AssertionError("Internal schema error: expected 41 features and 43 source columns.")

    print("=== WEEK 01: NSL-KDD ACQUISITION & VERIFICATION ===")
    paths = {name: download_file(name, info) for name, info in FILES.items()}
    train = load_dataset(paths["KDDTrain+.txt"])
    test = load_dataset(paths["KDDTest+.txt"])
    splits = {"train": train, "test": test}

    for split_name, frame in splits.items():
        if frame.shape != (FILES["KDDTrain+.txt"]["expected_rows"] if split_name == "train" else FILES["KDDTest+.txt"]["expected_rows"], 45):
            raise AssertionError(f"{split_name}: unexpected processed shape {frame.shape}")
        validate_family_distribution(split_name, frame)

    quality_report = build_quality_report(splits)
    validate_quality_report(quality_report)
    print("[OK] Structure, labels, family distributions and data-quality checks passed.")

    # Write outputs only after all blocking validations pass.
    train.to_csv(PROCESSED / "train_verified.csv", index=False)
    test.to_csv(PROCESSED / "test_verified.csv", index=False)
    quality_report.to_csv(REPORTS / "data_quality_summary.csv", index=False)

    for split_name, frame in splits.items():
        frame["attack_family"].value_counts().rename_axis("attack_family").reset_index(
            name="records"
        ).to_csv(REPORTS / f"{split_name}_family_distribution.csv", index=False)
        frame["attack_name"].value_counts().rename_axis("attack_name").reset_index(
            name="records"
        ).to_csv(REPORTS / f"{split_name}_attack_name_distribution.csv", index=False)

    train_attack_names = set(train["attack_name"].unique()) - {"normal"}
    test_attack_names = set(test["attack_name"].unique()) - {"normal"}
    unseen_test_attacks = sorted(test_attack_names - train_attack_names)
    pd.DataFrame({"test_attack_not_seen_in_train": unseen_test_attacks}).to_csv(
        REPORTS / "unseen_test_attacks.csv", index=False
    )

    mapping_frame = pd.read_csv(DOCS / "attack_mapping.csv")
    mapping_frame["mapping_basis"] = (
        "Project-selected conventional NSL-KDD family taxonomy; see README references."
    )
    mapping_frame.to_csv(REPORTS / "attack_family_mapping.csv", index=False)
    save_feature_inventory()

    metadata = {
        "dataset": "NSL-KDD",
        "source_note": (
            "KDDTrain+ was downloaded from a Zenodo-hosted mirror; KDDTest+ was "
            "downloaded from the jmnwong GitHub mirror; UNB documentation is used "
            "for dataset background. These are distinct source locations."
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
                    "Pinned project checksum; the KDDTest+ value was calculated locally "
                    "and is not claimed to be source-published."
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
            "Preserve the supplied KDDTrain+ and KDDTest+ partitions; do not randomly "
            "recombine or re-split them for the primary evaluation."
        ),
        "label_protocol": (
            "Keep attack_name and difficulty_level; derive attack_family and "
            "binary_label as additional columns."
        ),
        "attack_family_taxonomy": (
            "Project-selected conventional grouping: httptunnel is R2L and worm is DoS. "
            "Published papers do not all use identical attack-family taxonomies; "
            "the selected convention is documented in README.md and checked against "
            "the expected class counts."
        ),
        "expected_family_counts": EXPECTED_FAMILY_COUNTS,
        "observed_family_counts": {
            name: {k: int(v) for k, v in frame["attack_family"].value_counts().to_dict().items()}
            for name, frame in splits.items()
        },
        "unseen_test_attack_names": unseen_test_attacks,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "md5_note": "MD5 is used as a file identity/integrity check, not as a modern cryptographic security guarantee.",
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
    for split_name, frame in splits.items():
        print(f"\n{split_name.title()} family distribution:")
        print(frame["attack_family"].value_counts().to_string())
    print("\nUnseen test attack names:")
    print(unseen_test_attacks)
    print("\n[COMPLETE] All blocking validations passed; reports and processed CSVs saved.")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"\n[FAILED] {error}", file=sys.stderr)
        raise SystemExit(1)
