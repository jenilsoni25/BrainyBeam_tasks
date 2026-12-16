
from pathlib import Path

reports = [
    "data_quality_summary.csv",
    "unseen_test_attacks.csv",
    "train_family_distribution.csv",
    "test_family_distribution.csv",
    "attack_family_mapping.csv",
]

for filename in reports:
    path = Path("reports") / filename

    print("\n" + "=" * 65)
    print(filename.upper())
    print("=" * 65)

    if path.exists():
        print(path.read_text(encoding="utf-8"))
    else:
        print("[FILE NOT FOUND]")

metadata = Path("reports/dataset_metadata.json")

print("\n" + "=" * 65)
print("DATASET METADATA")
print("=" * 65)

if metadata.exists():
    print(metadata.read_text(encoding="utf-8"))
else:
    print("[FILE NOT FOUND]")
