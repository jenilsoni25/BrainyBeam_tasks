# Week 01 Report – NSL-KDD Dataset Acquisition and Documentation

**Project:** Explainable Retrieval-Augmented Cybersecurity Assistant for Network Threat Detection  
**Student:** [Your name]  
**Reporting period:** Week 01  
**Date:** [Date]

## 1. Objective
Acquire the NSL-KDD benchmark, document its labels and features, verify the supplied train/test partitions, and define a separate protocol for any future transfer benchmark.

## 2. Dataset source and provenance
- Original documentation: https://www.unb.ca/cic/datasets/nsl.html
- Actual download source: https://zenodo.org/records/17424143
- Explain that the original UNB page currently states the files are no longer available there.
- List downloaded filenames and verified checksums from `reports/dataset_metadata.json`.

## 3. Dataset structure
Report the observed number of rows, 41 network features, label fields, data types, and file formats. Do not fill this section with expected values alone; use your generated reports.

## 4. Label taxonomy
Explain Normal, DoS, Probe, R2L and U2R. Attach `docs/attack_mapping.csv` and summarize any mapping convention requiring confirmation.

## 5. Official split protocol
Describe KDDTrain+ and KDDTest+ separately. State that the supplied partitions were preserved and no random re-splitting was performed.

## 6. Verification results
Insert observed values from:
- `reports/data_quality_summary.csv`
- train/test family distributions
- train/test attack-name distributions
- `reports/unseen_test_attacks.csv`
- `reports/feature_inventory.csv`

## 7. Additional benchmark plan
Name CIC-IDS2017 only as a future, separate transfer benchmark candidate. Explain that its schema and label taxonomy differ and must not be merged directly with NSL-KDD.

## 8. Limitations
NSL-KDD is an older benchmark and cannot by itself establish performance on current live network traffic. A benchmark result is not proof of production readiness.

## 9. Conclusion
Summarize what was acquired, verified and documented. List any unresolved issues honestly.

## Appendix
Attach the generated metadata and relevant CSV reports. Do not attach virtual environments, caches, or temporary download fragments.
