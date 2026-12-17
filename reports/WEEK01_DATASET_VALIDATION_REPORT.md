# Week 01 – NSL-KDD Dataset Acquisition and Validation Report



## 1. Project Information



**Project:** Explainable Retrieval-Augmented Cybersecurity Assistant for Network Threat Detection

**Technology:** Data Science and Machine Learning

**Week:** 01

**Dataset:** NSL-KDD



## 2. Objective



The objective of Week 01 was to acquire the NSL-KDD dataset, inspect its structure, understand its attack labels, document attack-family mappings, preserve the supplied training and testing partitions, and perform initial data-quality validation.



## 3. Dataset Acquisition



Two NSL-KDD files were acquired from separate hosting locations.



| Dataset file | Records | Source | Delimiter |

|---|---:|---|---|

| KDDTrain+ | 125,973 | Zenodo-hosted mirror | TAB |

| KDDTest+ | 22,544 | GitHub mirror | COMMA |



**Training source:**

https://zenodo.org/records/17424143/files/KDDTrain%2B.txt?download=1



**Testing source:**

https://raw.githubusercontent.com/jmnwong/NSL-KDD-Dataset/master/KDDTest%2B.txt



The training file's observed MD5 checksum matched the configured checksum.



The testing file's observed MD5 matched the project-pinned checksum. This checksum was calculated locally and is not claimed to be source-published.



## 4. Dataset Structure



Each original dataset file contains:



- 41 network traffic features.

- 1 attack-name label.

- 1 difficulty-level field.



Therefore, each original file contains 43 columns.



The processed datasets contain 45 columns after adding:



- `attack_family`

- `binary_label`



The original attack name and difficulty-level fields were retained.



## 5. Attack-Family Mapping



The project maps attack names into five categories:



| Attack family | Description |

|---|---|

| Normal | Legitimate network activity |

| DoS | Denial of Service |

| Probe | Network probing and scanning |

| R2L | Remote-to-Local access |

| U2R | User-to-Root privilege escalation |



The mapping contains 40 unique attack names.



The project uses a documented conventional mapping in which:



- `httptunnel` is assigned to R2L.

- `worm` is assigned to DoS.



Attack-family taxonomies can vary between published studies. The project therefore documents its selected convention and validates the resulting family distributions.



Binary labels are:



- Normal → Benign

- DoS, Probe, R2L and U2R → Attack



## 6. Training and Testing Distribution



### Training dataset



| Attack family | Records |

|---|---:|

| Normal | 67,343 |

| DoS | 45,927 |

| Probe | 11,656 |

| R2L | 995 |

| U2R | 52 |

| **Total** | **125,973** |



### Testing dataset



| Attack family | Records |

|---|---:|

| Normal | 9,711 |

| DoS | 7,460 |

| Probe | 2,421 |

| R2L | 2,885 |

| U2R | 67 |

| **Total** | **22,544** |



The supplied training and testing partitions were preserved. They were not randomly recombined or re-split.



## 7. Data-Quality Validation



The following checks were performed on both processed datasets:



| Validation check | Training | Testing |

|---|---:|---:|

| Missing cells | 0 | 0 |

| Duplicate full processed rows | 0 | 0 |

| Invalid numeric feature cells | 0 | 0 |

| Infinite numeric feature cells | 0 | 0 |

| Negative integer feature cells | 0 | 0 |

| Fractional integer feature cells | 0 | 0 |

| Rate feature values outside 0–1 | 0 | 0 |

| Invalid binary feature values | 0 | 0 |



All reported checks passed.



## 8. Feature Inventory



A feature inventory was generated for all 41 network traffic features.



The inventory documents:



- Feature names.

- Data type groups.

- Availability in training and testing.

- Eligibility as model-input candidates.



All 41 features are available in both partitions.



The attack-name label, attack-family label, binary label and difficulty-level field are not intended to be model input features.



## 9. Unseen Test Attack Names



A comparison of attack names in the training and testing partitions identified 17 attack names present in testing but absent from training.



These names are documented in `reports/unseen_test_attacks.csv`.



They are important for understanding the dataset's generalization challenge. Their presence does not mean the attack names are missing from the project's mapping.



No model evaluation or generalization performance claim is made at this stage.



## 10. Generated Deliverables



The following technical artifacts were generated:



- `data/processed/train_verified.csv`

- `data/processed/test_verified.csv`

- `docs/attack_mapping.csv`

- `reports/attack_family_mapping.csv`

- `reports/data_quality_summary.csv`

- `reports/dataset_metadata.json`

- `reports/feature_inventory.csv`

- `reports/train_family_distribution.csv`

- `reports/test_family_distribution.csv`

- `reports/train_attack_name_distribution.csv`

- `reports/test_attack_name_distribution.csv`

- `reports/unseen_test_attacks.csv`



## 11. Limitations and Considerations



1. NSL-KDD is a benchmark dataset and may not fully represent modern real-world network traffic.

2. The training and testing files were obtained from separate mirrors.

3. The selected attack-family taxonomy is documented because published taxonomies may differ.

4. The dataset has class imbalance, particularly in the U2R and R2L families.

5. The 17 unseen test attack names should be considered when designing evaluation experiments.

6. Feature preprocessing, model training, explainability and retrieval-augmented generation are outside the scope of this Week 01 validation report.



## 12. Conclusion



Week 01 successfully established the NSL-KDD dataset foundation for the cybersecurity assistant project.



Both dataset partitions were acquired, parsed, mapped into five attack families, and validated. The original train/test separation was preserved, all 41 network features were inventoried, and the generated quality reports showed zero issues across the reported validation checks.



The dataset is ready to proceed to exploratory data analysis and subsequent preprocessing and model-development stages, subject to the limitations documented above.
