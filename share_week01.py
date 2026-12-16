
from pathlib import Path
import zipfile

files = [
    "reports/data_quality_summary.csv",
    "reports/unseen_test_attacks.csv",
    "reports/dataset_metadata.json",
    "reports/feature_inventory.csv",
    "reports/train_family_distribution.csv",
    "reports/test_family_distribution.csv",
]

output = Path("Week01_Reports.zip")

with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as zipf:
    for filename in files:
        path = Path(filename)

        if path.exists():
            zipf.write(path, arcname=path.name)
            print("[ADDED]", filename)
        else:
            print("[MISSING]", filename)

print("\nCreated:", output.resolve())
