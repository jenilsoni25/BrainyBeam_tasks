# Explainable RAG Cybersecurity Assistant for Network Threat Detection

## 1. Project Overview

The **Explainable RAG Cybersecurity Assistant for Network Threat Detection** is a data science and cybersecurity project focused on understanding network traffic, detecting potential intrusions, and providing explainable insights into security threats.

The project aims to combine machine learning, Explainable AI (XAI), and Retrieval-Augmented Generation (RAG) to support network threat detection and interpretation.

The initial development phase uses the **NSL-KDD dataset** to establish a verified and structured foundation for subsequent experiments.

This repository contains the completed **Week 01 – Dataset Acquisition, Verification, Preprocessing, and Analysis** work.

## 2. Project Objectives

- Acquire and verify the NSL-KDD dataset.
- Understand network traffic features and attack categories.
- Preserve the original training and testing partitions.
- Perform data preprocessing and quality validation.
- Map individual attack names into broader attack families.
- Identify attack patterns and unseen attack names.
- Generate structured reports for further analysis.
- Prepare reliable data for subsequent machine learning experiments.

## 3. Dataset – NSL-KDD

The project uses the **NSL-KDD dataset**, a benchmark dataset commonly used for network intrusion detection research.

It contains network connection records representing both normal network activity and different categories of cyberattacks.

### Dataset Details

| Description | Training Set | Testing Set |
|---|---:|---:|
| Total Records | 125,973 | 22,544 |
| Network Features | 41 | 41 |
| Original Label Columns | 2 | 2 |
| Total Original Columns | 43 | 43 |

The original dataset contains:
- 41 network traffic features
- Attack name
- Difficulty level

### Dataset Files

| File | Description |
|---|---|
| `KDDTrain+.txt` | Original training dataset |
| `KDDTest+.txt` | Original testing dataset |
| `train_verified.csv` | Processed and verified training dataset |
| `test_verified.csv` | Processed and verified testing dataset |

### Dataset Provenance

- Dataset reference: [UNB NSL-KDD Dataset](https://www.unb.ca/cic/datasets/nsl.html)
- Download mirror: [NSL-KDD on Zenodo](https://zenodo.org/records/17424143)

The downloaded dataset files are verified using their expected MD5 checksums and record counts.

## 4. Attack Categories

Individual attack names are grouped into five major categories.

| Attack Family | Description |
|---|---|
| Normal | Legitimate network traffic |
| DoS | Denial of Service attacks |
| Probe | Network scanning and reconnaissance |
| R2L | Remote-to-Local attacks |
| U2R | User-to-Root privilege escalation |

The attack family labels are derived using a project-defined mapping convention. The original attack names are preserved.

## 5. Week 01 – Completed Work

Week 01 focused on acquiring, verifying, preprocessing, and analyzing the NSL-KDD dataset.

### 5.1 Dataset Acquisition

- Acquired the original NSL-KDD training and testing datasets.
- Stored raw dataset files separately.
- Verified dataset files using MD5 checksums.
- Checked the expected number of records.

### 5.2 Dataset Verification

- Verified the original 43-column structure.
- Confirmed the 41 network features and two label columns.
- Preserved the official training and testing partitions.
- Avoided random re-splitting of the dataset.

### 5.3 Data Preprocessing

- Loaded the original dataset files.
- Validated and processed network traffic features.
- Preserved original attack names and difficulty levels.
- Added two derived columns:
  - `attack_family`
  - `binary_label`
- Exported verified training and testing datasets into CSV format.

### 5.4 Attack Family Mapping

- Grouped individual attack names into five attack families.
- Maintained the original attack labels.
- Documented the attack mapping convention.
- Identified attack names appearing in the testing dataset but not in the training dataset.

### 5.5 Data Quality Analysis

The following validation checks were performed:

- Missing value detection
- Duplicate record detection
- Numeric data validation
- Infinite value detection
- Rate feature validation
- Binary feature validation
- Dataset structure validation
- Training and testing consistency checks

### 5.6 Report Generation

Generated structured reports covering:

- Dataset metadata
- Feature inventory
- Data quality summary
- Training attack distribution
- Testing attack distribution
- Training attack family distribution
- Testing attack family distribution
- Unseen testing attack names
- Attack family mapping

## 6. Project Structure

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
├── requirements.txt
├── README.md
└── .gitignore
```

## 7. Technologies Used

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| Pandas | Data manipulation and analysis |
| NumPy | Numerical operations |
| Matplotlib | Data visualization |
| Seaborn | Statistical visualization |
| Git | Version control |
| GitHub | Source code management |

## 8. Installation and Setup

### Step 1: Clone the Repository

```bash
git clone https://github.com/jenilsoni25/BrainyBeam_tasks.git
```

### Step 2: Navigate to the Project Directory

```bash
cd BrainyBeam_tasks
```

### Step 3: Create a Virtual Environment

```bash
python -m venv .venv
```

### Step 4: Activate the Environment

For Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

### Step 5: Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 6: Execute the Week 01 Script

```bash
python run_week01_corrected.py
```

**Note:** The script expects the raw dataset files to be available in `data/raw/`. If the files already exist, the script verifies them instead of downloading them again.

## 9. Reports and Documentation

The repository contains two supporting directories:

**`docs/`**
- `attack_mapping.csv` – Documents the mapping of individual attack names into attack families.
- `feature_groups.md` – Describes the grouping of network traffic features.

**`reports/`**

Contains generated outputs related to:
- Dataset metadata
- Feature inventory
- Data quality validation
- Attack distributions
- Attack family distributions
- Unseen testing attack names
- Attack family mapping

These reports provide transparency into the dataset preparation and validation process.

## 10. Important Notes

- The original NSL-KDD training and testing partitions are preserved.
- Original attack names and difficulty levels are retained.
- Attack family labels are derived using a project-defined mapping convention.
- Unseen attack names in the testing dataset are documented separately.
- Dataset verification does not represent machine learning model performance.
- The processed datasets are intended for subsequent network intrusion detection experiments.

## 11. Author

**Jenil Soni**

M.Sc. Data Science

GitHub: [@jenilsoni25](https://github.com/jenilsoni25)

---

**Project:** Brainy Beam – Explainable RAG Cybersecurity Assistant for Network Threat Detection

**Current Milestone:** Week 01 – NSL-KDD Dataset Acquisition, Verification, Preprocessing, and Analysis