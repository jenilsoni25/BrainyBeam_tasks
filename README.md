# Explainable RAG Cybersecurity Assistant for Network Threat Detection

An MSc Data Science and Cybersecurity project focused on network intrusion detection, explainable threat analysis, and contextual cybersecurity insights.

## 1. Project Overview

The **Explainable RAG Cybersecurity Assistant for Network Threat Detection** aims to develop a system that can analyze network traffic, identify potential threats, explain detection results, and provide relevant cybersecurity information.

The planned system will combine:

- **Machine Learning:** Network intrusion detection and attack classification.
- **Explainable AI (XAI):** Interpretation of model predictions.
- **Retrieval-Augmented Generation (RAG):** Retrieval of relevant cybersecurity knowledge to provide contextual explanations.

The project is currently in its initial development phase, focusing on acquiring, verifying, preprocessing, and documenting the NSL-KDD dataset.

## 2. Project Objectives

1. Acquire and verify the NSL-KDD dataset.
2. Preserve the original training and testing partitions.
3. Perform data quality checks and preprocessing.
4. Map individual attack names into broader attack categories.
5. Prepare structured datasets for machine learning.
6. Develop intrusion detection models.
7. Integrate Explainable AI techniques.
8. Explore RAG-based cybersecurity explanations.

## 3. Dataset Information

### NSL-KDD Dataset

The project uses the **NSL-KDD network intrusion detection dataset**, which contains normal network connections and different types of network attacks.

| Dataset file | Records | Purpose |
|---|---:|---|
| KDDTrain+ | 125,973 | Training |
| KDDTest+ | 22,544 | Testing |

**Dataset structure:**

- 41 network traffic features.
- 1 original attack-name label.
- 1 difficulty-level field.
- 43 original columns.
- 45 columns after adding two derived labels.

### Dataset Sources

The project uses the following dataset mirrors:

- **KDDTrain+:** [Zenodo-hosted mirror](https://zenodo.org/records/17424143)
- **KDDTest+:** [GitHub NSL-KDD dataset mirror](https://github.com/jmnwong/NSL-KDD-Dataset)
- **Original dataset documentation:** [University of New Brunswick (UNB)](https://www.unb.ca/cic/datasets/nsl.html)

- MDPI — A Hybrid Intrusion Detection Model Using EGA-PSO and Improved Random Forest Method
- MDPI — An Efficient Intrusion Detection Method Based on LightGBM and Autoencoder

The training and testing files have separate download sources. The project does not claim that both files were downloaded from the same source.

## 4. Attack Categories


### Attack-family taxonomy convention

This project uses the following selected NSL-KDD attack-family convention:

- `httptunnel` is classified as R2L.
- `worm` is classified as DoS.

Published research does not use exactly the same grouping in every study.
The project therefore documents its selected convention explicitly in
`docs/attack_mapping.csv`.

The expected train/test family distributions are checked by the Week 01
pipeline to detect unintended changes in the mapping.



Individual attack names are mapped into five broader categories.

| Category | Description |
|---|---|
| Normal | Benign network activity |
| DoS | Denial of Service |
| Probe | Surveillance and scanning |
| R2L | Remote to Local |
| U2R | User to Root |

The mapping is maintained in:

`docs/attack_mapping.csv`

The NSL-KDD dataset supplies individual attack names. The broader attack-family labels are derived using the project's mapping convention in `src/label_mapping.py`.

Some attack-family classifications can vary across published taxonomies. Therefore, the mapping should be treated as a documented project convention and reviewed against appropriate references and mentor guidance.

## 5. Week 01 – Dataset Acquisition and Verification

**Status: Completed**

The first development phase focused on dataset acquisition, structural verification, label mapping, and reporting.

### Completed Tasks

- Acquired KDDTrain+ and KDDTest+.
- Verified file integrity using pinned MD5 checksums.
- Checked expected record counts.
- Verified the original 43-column dataset structure.
- Confirmed the different delimiters used by the two source files.
- Preserved the supplied training and testing partitions.
- Added `attack_family` and `binary_label` columns.
- Checked missing values and duplicate records.
- Checked numeric feature validity and infinite values.
- Checked rate features and binary feature ranges.
- Generated dataset quality and feature inventory reports.
- Generated attack-family distribution and metadata reports.

### Processed Dataset Structure

The processed datasets contain 45 columns:

| Column group | Number of columns |
|---|---:|
| Network traffic features | 41 |
| Original attack name | 1 |
| Difficulty level | 1 |
| Derived attack family | 1 |
| Derived binary label | 1 |
| **Total** | **45** |

The binary classification labels are:

- `Benign` – Normal network activity.
- `Attack` – Malicious network activity.

### Dataset Distribution

Training data:

| Attack Family | Records |
|---|---:|
| Normal | 67,343 |
| DoS | 45,927 |
| Probe | 11,656 |
| R2L | 995 |
| U2R | 52 |
| **Total** | **125,973** |


Testing data:
| Attack family | Records |
|---|---:|
| Normal | 9,711 |
| DoS | 7,460 |
| Probe | 2,421 |
| R2L | 2,885 |
| U2R | 67 |
| **Total** | **22,544** |

These distributions use the project's current attack-family mapping convention.

## 6. Important Dataset Considerations

### Original Train/Test Split

The supplied KDDTrain+ and KDDTest+ partitions are preserved.

The primary evaluation should use these original partitions rather than randomly recombining the datasets and creating a new split.

### Unseen Test Attacks

Some attack names appear in the test partition but not in the training partition.

These are considered unseen attack names relative to the training data. This does not mean that they are missing from the attack mapping.

### Avoiding Data Leakage

Only the 41 network traffic features should be considered as model input candidates.

The following columns must not be used as model input features when predicting their corresponding labels:

- `attack_name`
- `difficulty_level`
- `attack_family`
- `binary_label`

Using target-derived information as input could cause data leakage and misleading evaluation results.

### Checksum Verification

MD5 checksums are used as file identity and integrity checks against the values pinned in the project.

A matching checksum confirms that the local file matches the configured checksum. It does not independently establish the authenticity of the source.

## 7. Project Structure

```text
BrainyBeam_tasks/
│
├── data/
│   ├── raw/
│   │   ├── KDDTrain+.txt
│   │   └── KDDTest+.txt
│   │
│   └── processed/
│       ├── train_verified.csv
│       └── test_verified.csv
│
├── docs/
│   ├── attack_mapping.csv
│   └── feature_groups.md
│
├── reports/
│   ├── attack_family_mapping.csv
│   ├── data_quality_summary.csv
│   ├── dataset_metadata.json
│   ├── feature_inventory.csv
│   ├── test_attack_name_distribution.csv
│   ├── test_family_distribution.csv
│   ├── train_attack_name_distribution.csv
│   ├── train_family_distribution.csv
│   └── unseen_test_attacks.csv
│
├── src/
│   └── label_mapping.py
│
├── run_week01_corrected.py
├── share_week01.py
├── show_week01_reports.py
├── requirements.txt
├── .gitignore
└── README.md
```

**Note:** Diagnostic scripts, local backups, Python cache files, and generated ZIP archives are excluded from the core project structure.
## 8. Technologies Used

- Python
- Pandas
- Requests
- Git and GitHub

Future development may introduce machine learning, Explainable AI, and RAG-related libraries.

## 9. Installation and Setup

### Step 1: Clone the Repository

```bash
git clone https://github.com/jenilsoni25/BrainyBeam_tasks.git
```

### Step 2: Navigate to the Project

```bash
cd BrainyBeam_tasks
```

### Step 3: Create a Virtual Environment

```bash
python -m venv .venv
```

### Step 4: Activate the Environment

For Git Bash:

```bash
source .venv/Scripts/activate
```

For Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

### Step 5: Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 6: Run the Week 01 Pipeline

```bash
python run_week01_corrected.py
```

The pipeline checks the dataset files, downloads files when required, verifies configured checksums and record counts, preserves the original partitions, generates processed CSV files, and creates reports.

Run commands from the project root directory.

## 10. Generated Reports

The pipeline generates reports in the `reports/` directory, including:

- Dataset metadata and provenance.
- Data quality summary.
- Feature inventory.
- Training and testing attack-name distributions.
- Training family distribution.
- Testing family distribution.
- Attack-family mapping.
- Unseen test attack names.

These reports support dataset verification and documentation before model development.

## 11. Current Development Status

| Component | Status |
|---|---|
| NSL-KDD acquisition | Completed |
| Dataset verification | Completed |
| Data quality analysis | Completed |
| Attack-family mapping | Completed |
| Processed dataset generation | Completed |
| Dataset documentation | Completed |
| Machine learning models | Planned |
| Model evaluation | Planned |
| Explainable AI integration | Planned |
| RAG integration | Planned |
| Cybersecurity assistant interface | Planned |

## 12. Future Development

The next development phases are expected to include:

1. Exploratory Data Analysis (EDA).
2. Feature preprocessing and encoding.
3. Machine learning model development.
4. Model performance evaluation.
5. Explainable AI integration using suitable techniques.
6. Cybersecurity knowledge-base preparation.
7. Retrieval-Augmented Generation integration.
8. Development of an interactive cybersecurity assistant.

These components will be implemented and evaluated in subsequent project phases.

## 13. Author

**Jenil Soni**

M.Sc. Data Science

GitHub: [jenilsoni25](https://github.com/jenilsoni25)

---

*This repository is under active development as part of the Brainy Beam project.*
