"""
Week 01: NSL-KDD acquisition, verification, label mapping and reporting.

Run from the project root:
    python run_week01.py

The script downloads the full NSL-KDD train/test text files from a Zenodo
mirror, verifies known MD5 checksums, preserves the official partitions,
and writes inspection reports. It does NOT train a model.
"""
from pathlib import Path
import hashlib
import json
import sys
import requests
import pandas as pd

ROOT = Path(__file__).resolve().parent
RAW = ROOT / "data" / "raw"
PROCESSED = ROOT / "data" / "processed"
REPORTS = ROOT / "reports"
DOCS = ROOT / "docs"

RAW.mkdir(parents=True, exist_ok=True)
PROCESSED.mkdir(parents=True, exist_ok=True)
REPORTS.mkdir(parents=True, exist_ok=True)
DOCS.mkdir(parents=True, exist_ok=True)

# Zenodo mirror file URLs and MD5 checksums shown in its record.

FILES = {
    "KDDTrain+.txt": {
        "url": "https://zenodo.org/records/17424143/files/KDDTrain%2B.txt?download=1",
        "md5": "120b13c9092ab72d4902f2079143cc2c",
        "expected_rows": 125973,
    },
    "KDDTest+.txt": {
        "url": "https://raw.githubusercontent.com/jmnwong/NSL-KDD-Dataset/master/KDDTest%2B.txt",
        "md5": "7c6d1b1af246690766394920d6b4c751",
        "expected_rows": 22544,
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
ALL_COLUMNS = FEATURES + ["attack_name", "difficulty_level"]


# NSL-KDD Dataset: 41 features + attack label + difficulty level

COLUMN_NAMES = [
    "duration",
    "protocol_type",
    "service",
    "flag",
    "src_bytes",
    "dst_bytes",
    "land",
    "wrong_fragment",
    "urgent",
    "hot",
    "num_failed_logins",
    "logged_in",
    "num_compromised",
    "root_shell",
    "su_attempted",
    "num_root",
    "num_file_creations",
    "num_shells",
    "num_access_files",
    "num_outbound_cmds",
    "is_host_login",
    "is_guest_login",
    "count",
    "srv_count",
    "serror_rate",
    "srv_serror_rate",
    "rerror_rate",
    "srv_rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "srv_diff_host_rate",
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
    "attack_name",
    "difficulty_level"
]

# Verify column count
assert len(COLUMN_NAMES) == 43, "Incorrect number of NSL-KDD columns"


# NSL-KDD attack-family mapping. Unknown labels cause a hard error rather
# than being silently assigned to a potentially incorrect family.
ATTACK_MAP = {
    "normal": "Normal",
    # DoS
    "back": "DoS", "land": "DoS", "neptune": "DoS", "pod": "DoS",
    "smurf": "DoS", "teardrop": "DoS", "mailbomb": "DoS",
    "apache2": "DoS", "processtable": "DoS", "udpstorm": "DoS",
    # Probe
    "ipsweep": "Probe", "nmap": "Probe", "portsweep": "Probe",
    "satan": "Probe", "mscan": "Probe", "saint": "Probe",
    # Remote-to-Local
    "ftp_write": "R2L", "guess_passwd": "R2L", "imap": "R2L",
    "multihop": "R2L", "phf": "R2L", "spy": "R2L",
    "warezclient": "R2L", "warezmaster": "R2L", "sendmail": "R2L",
    "named": "R2L", "snmpgetattack": "R2L", "snmpguess": "R2L",
    "xlock": "R2L", "xsnoop": "R2L", "httptunnel": "R2L",
    "worm": "R2L",
    # User-to-Root
    "buffer_overflow": "U2R", "loadmodule": "U2R", "perl": "U2R",
    "rootkit": "U2R", "sqlattack": "U2R", "xterm": "U2R", "ps": "U2R",
}

def md5_file(path: Path) -> str:
    digest = hashlib.md5()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()

def download_file(filename: str, info: dict) -> Path:
    destination = RAW / filename
    if destination.exists():
        actual = md5_file(destination)
        if actual == info["md5"]:
            print(f"[OK] Existing file checksum verified: {filename}")
            return destination
        print(f"[WARN] Existing file checksum mismatch; downloading again: {filename}")
        destination.unlink()

    print(f"[DOWNLOAD] {filename}")
    response = requests.get(info["url"], stream=True, timeout=(30, 180))
    response.raise_for_status()
    temp_path = destination.with_suffix(destination.suffix + ".part")
    with temp_path.open("wb") as f:
        for chunk in response.iter_content(chunk_size=1024 * 1024):
            if chunk:
                f.write(chunk)
    actual = md5_file(temp_path)
    if actual != info["md5"]:
        temp_path.unlink(missing_ok=True)
        raise ValueError(
            f"Checksum mismatch for {filename}. Expected {info['md5']}, got {actual}. "
            "Do not use this file; inspect the source/download."
        )
    temp_path.replace(destination)
    print(f"[OK] Downloaded and checksum verified: {filename}")
    return destination



def load_dataset(path: Path) -> pd.DataFrame:

    # Select the correct delimiter for each source file
    delimiter_map = {
        "KDDTrain+.txt": "\t",
        "KDDTest+.txt": ","
    }

    if path.name not in delimiter_map:
        raise ValueError(f"Unknown dataset file: {path.name}")

    delimiter = delimiter_map[path.name]

    df = pd.read_csv(
        path,
        sep=delimiter,
        header=None,
        names=COLUMN_NAMES
    )

    # Validate the original dataset structure
    if df.shape[1] != 43:
        raise ValueError(
            f"{path.name}: expected 43 columns, got {df.shape[1]}"
        )

    # Normalize attack labels
    df["attack_name"] = (
        df["attack_name"]
        .astype(str)
        .str.strip()
        .str.lower()
        .str.rstrip(".")
    )

    # Map attack names to five families
    df["attack_family"] = df["attack_name"].map(ATTACK_MAP)

    unknown = sorted(
        df.loc[df["attack_family"].isna(), "attack_name"].unique()
    )

    if unknown:
        raise ValueError(
            f"Unmapped attack labels in {path.name}: {unknown}"
        )

    # Binary classification label
    df["binary_label"] = df["attack_family"].map(
        lambda value: "Normal" if value == "Normal" else "Attack"
    )

    return df

def save_feature_dictionary():
    rows = []
    for name in FEATURES:
        if name in {"protocol_type", "service", "flag"}:
            kind = "Categorical"
        elif name in {"land", "logged_in", "root_shell", "is_host_login", "is_guest_login"}:
            kind = "Binary"
        else:
            kind = "Numeric"
        rows.append({"feature": name, "data_type_group": kind,
                     "available_in_train_and_test": "Yes",
                     "description": "See NSL-KDD/KDD Cup feature documentation; definition not inferred here."})
    pd.DataFrame(rows).to_csv(REPORTS / "feature_inventory.csv", index=False)

def main():
    print("=== WEEK 01: NSL-KDD DATA ACQUISITION & VERIFICATION ===")
    paths = {name: download_file(name, info) for name, info in FILES.items()}

    train = load_dataset(paths["KDDTrain+.txt"])
    test = load_dataset(paths["KDDTest+.txt"])

    # Verify expected official partition sizes and column count.
    
    # Verify expected official partition sizes and original columns.
    for name, frame in [("train", train), ("test", test)]:

        if len(frame.columns) != 45:
            raise AssertionError(
                f"{name}: expected 45 processed columns, got {len(frame.columns)}"
            )

        if frame.shape[1] - 2 != 43:
            raise AssertionError(
                f"{name}: original dataset should contain 43 columns"
            )

    if len(train) != FILES["KDDTrain+.txt"]["expected_rows"]:
        raise AssertionError(
            f"Unexpected training row count: {len(train)}"
        )

    if len(test) != FILES["KDDTest+.txt"]["expected_rows"]:
        raise AssertionError(
            f"Unexpected test row count: {len(test)}"
        )

    print("[OK] Training and testing partitions verified.")


    # Preserve original split. No random re-splitting, oversampling or scaling in Week 01.
    train.to_csv(PROCESSED / "train_verified.csv", index=False)
    test.to_csv(PROCESSED / "test_verified.csv", index=False)

    # Class distributions for both granular and grouped labels.
    for split_name, frame in [("train", train), ("test", test)]:
        frame["attack_family"].value_counts().rename_axis("attack_family").reset_index(
            name="records"
        ).to_csv(REPORTS / f"{split_name}_family_distribution.csv", index=False)
        frame["attack_name"].value_counts().rename_axis("attack_name").reset_index(
            name="records"
        ).to_csv(REPORTS / f"{split_name}_attack_name_distribution.csv", index=False)

    train_attacks = set(train["attack_name"].unique()) - {"normal"}
    test_attacks = set(test["attack_name"].unique()) - {"normal"}
    unseen_test_attacks = sorted(test_attacks - train_attacks)

    # Data quality summary. Duplicates are counted, not deleted.
    quality_rows = []
    for split_name, frame in [("train", train), ("test", test)]:
        quality_rows.append({
            "split": split_name,
            "rows": len(frame),
            "columns_including_labels": len(frame.columns) - 2,  # source's 43 columns
            "network_features": len(FEATURES),
            "missing_cells": int(frame.isna().sum().sum()),
            "duplicate_full_rows": int(frame.duplicated().sum()),
            "unique_attack_names": int(frame["attack_name"].nunique()),
            "unique_attack_families": int(frame["attack_family"].nunique()),
        })
    pd.DataFrame(quality_rows).to_csv(REPORTS / "data_quality_summary.csv", index=False)

    pd.DataFrame({"test_attack_not_seen_in_train": unseen_test_attacks}).to_csv(
        REPORTS / "unseen_test_attacks.csv", index=False
    )
    save_feature_dictionary()

    metadata = {
        "dataset": "NSL-KDD",
        "source_note": "Files downloaded from a Zenodo-hosted mirror; original dataset documentation is hosted by UNB.",
        "train_file": "KDDTrain+.txt",
        "test_file": "KDDTest+.txt",
        "train_records": len(train),
        "test_records": len(test),
        "network_features": len(FEATURES),
        "source_columns": 43,
        "split_protocol": "Preserve the provided KDDTrain+ and KDDTest+ partitions; do not randomly recombine or split.",
        "label_protocol": "Keep attack_name; derive attack_family and binary_label as additional columns.",
        "unseen_test_attack_names": unseen_test_attacks,
        "checksums_md5": {name: md5_file(path) for name, path in paths.items()},
        "note": "MD5 is used here to check file identity/integrity against the mirror's published checksum, not as a modern cryptographic security guarantee."
    }
    (REPORTS / "dataset_metadata.json").write_text(
        json.dumps(metadata, indent=2), encoding="utf-8"
    )

    print("\n=== VERIFICATION SUMMARY ===")
    print(f"Training records: {len(train):,}")
    print(f"Testing records : {len(test):,}")
    print(f"Network features: {len(FEATURES)}")
    print(f"Total columns   : 43 (41 features + attack name + difficulty)")
    print("\nTraining family distribution:")
    print(train["attack_family"].value_counts().to_string())
    print("\nTesting family distribution:")
    print(test["attack_family"].value_counts().to_string())
    print("\nTest attack names not observed in training:")
    print(unseen_test_attacks)
    print("\n[COMPLETE] Reports saved in reports/ and verified CSVs in data/processed/")
    print("Review the generated reports before submitting them.")

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"\n[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)
