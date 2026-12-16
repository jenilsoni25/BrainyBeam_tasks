# Week 01 – NSL-KDD Dataset Acquisition & Verification

## Goal
Acquire the full NSL-KDD training and testing partitions, document labels and features,
verify the files, and preserve the official split. This starter kit does not train a model.

## Dataset provenance
- Original dataset documentation: https://www.unb.ca/cic/datasets/nsl.html
- Download mirror used by this starter kit: https://zenodo.org/records/17424143
- The original UNB page currently reports that the dataset is no longer available there.
  Therefore, describe the actual downloaded files as coming from the Zenodo mirror.
- The script verifies the MD5 checksums published for the two downloaded text files.

## Setup (Windows PowerShell)
```powershell
cd path\to\Week01_NSL_KDD_Starter_Kit
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python run_week01.py
```

If PowerShell blocks activation, run:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

## What the script does
1. Downloads `KDDTrain+.txt` and `KDDTest+.txt` into `data/raw/`.
2. Checks their MD5 values against the Zenodo record.
3. Reads 41 network features plus attack name and difficulty level (43 source columns).
4. Normalizes attack-name spelling/case and maps each attack to Normal, DoS, Probe, R2L or U2R.
5. Adds a binary `Normal`/`Attack` label while retaining the original attack name.
6. Preserves train and test partitions; it does not randomly split or combine them.
7. Writes verified CSVs and reports.

## Expected full partition sizes
- KDDTrain+: 125,973 records
- KDDTest+: 22,544 records
- Network features: 41
- Source columns: 43 (41 features + attack name + difficulty level)

If the script reports a different row count or checksum, stop and investigate; do not silently accept the files.

## Generated output
- `data/raw/`: downloaded original TXT files
- `data/processed/train_verified.csv`, `test_verified.csv`: mapped copies with added labels
- `reports/train_family_distribution.csv`
- `reports/test_family_distribution.csv`
- `reports/train_attack_name_distribution.csv`
- `reports/test_attack_name_distribution.csv`
- `reports/data_quality_summary.csv`
- `reports/unseen_test_attacks.csv`
- `reports/feature_inventory.csv`
- `reports/dataset_metadata.json`

## Important methodology notes
- Do not combine train and test before evaluation.
- Do not randomly repartition the supplied benchmark for the primary experiment.
- Do not delete duplicates merely because they exist; report them and investigate.
- Do not scale, encode, oversample or perform feature selection in this acquisition task.
- Keep the original `attack_name` column. Family and binary labels are additional derived columns.
- The attack mapping is documented in `src/attack_mapping.csv`; review it and any ambiguous label conventions with your mentor.
- NSL-KDD is an older benchmark and does not represent all modern network environments.

## Optional later transfer benchmark
CIC-IDS2017 is a possible separate modern benchmark for a later transfer/generalization experiment.
Do not append it to NSL-KDD. It has a different schema and label taxonomy and requires a separate mapping and preprocessing protocol.
Official page: https://www.unb.ca/cic/datasets/ids-2017.html

## Week 01 completion criteria
- [ ] Both full files downloaded
- [ ] Both checksums verified
- [ ] Train/test row counts match expected values
- [ ] 41 network features confirmed
- [ ] Attack labels mapped with no unknown labels
- [ ] Train/test distributions saved separately
- [ ] Unseen test attack names documented
- [ ] Feature inventory and metadata saved
- [ ] Report reviewed and limitations documented
