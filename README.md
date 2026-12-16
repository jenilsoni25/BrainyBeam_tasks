# Explainable RAG Cybersecurity Assistant for Network Threat Detection

## Project Overview

The **Explainable RAG Cybersecurity Assistant for Network Threat Detection** is a cybersecurity-focused data science project aimed at exploring network intrusion detection using machine learning, explainable AI, and Retrieval-Augmented Generation (RAG).

The project uses the **NSL-KDD dataset** to study network traffic patterns, identify potential intrusions, and organize attack information for further analysis and development.

This repository currently contains the completed **Week 01 – Dataset Acquisition, Verification, Preprocessing, and Analysis** work.

## Project Objectives

- Acquire and verify the NSL-KDD dataset.
- Understand network traffic features and attack categories.
- Preserve the original training and testing partitions.
- Perform data quality checks and preprocessing.
- Map individual attack names into broader attack families.
- Generate structured reports for further analysis.
- Establish a reliable dataset foundation for subsequent project development.

## Dataset – NSL-KDD

The project uses the **NSL-KDD dataset**, a benchmark dataset widely used for network intrusion detection research.

The dataset contains network connection records categorized as normal traffic or different types of attacks.

### Dataset Details

| Description | Training Set | Testing Set |
|---|---:|---:|
| Total Records | 125,973 | 22,544 |
| Network Features | 41 | 41 |
| Original Label Columns | 2 | 2 |
| Total Original Columns | 43 | 43 |

The original label columns represent the attack name and difficulty level.

### Attack Categories

The project groups individual attack names into five major categories:

| Attack Family | Description |
|---|---|
| Normal | Legitimate network traffic |
| DoS | Denial of Service attacks |
| Probe | Network scanning and reconnaissance |
| R2L | Remote-to-Local attacks |
| U2R | User-to-Root privilege escalation |

## Week 01 – Completed Work

The first week focused on dataset acquisition, verification, preprocessing, and analysis.

### 1. Dataset Acquisition
- Acquired the original NSL-KDD training and testing datasets.
- Stored the raw dataset files separately.
- Verified the downloaded files using MD5 checksums.

### 2. Dataset Verification
- Verified the expected record counts.
- Confirmed the original 43-column dataset structure.
- Preserved the official training and testing partitions.
- Avoided random re-splitting of the dataset.

### 3. Data Preprocessing
- Loaded and processed the original dataset files.
- Preserved the original attack names and difficulty levels.
- Added `attack_family` and `binary_label` columns.
- Generated verified CSV files for both dataset partitions.

### 4. Attack Family Mapping
- Mapped individual attack names into five broader attack families.
- Maintained the original attack labels.
- Documented the mapping convention for transparency.
- Identified attack names in the testing dataset that were not present in the training dataset.

### 5. Data Quality Analysis

The following checks were performed:

- Missing value detection
- Duplicate record detection
- Numeric data validation
- Infinite value detection
- Rate feature validation
- Binary feature validation
- Training and testing dataset consistency

### 6. Report Generation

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

## Project Structure

```text
Explainable_RAG_Cybersecurity_Assistant/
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

## Technologies Used

- **Python** – Main programming language
- **Pandas** – Data manipulation and analysis
- **NumPy** – Numerical operations
- **Matplotlib** – Data visualization
- **Seaborn** – Statistical visualization
- **Git and GitHub** – Version control and project management

## Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/jenilsoni25/BrainyBeam_tasks.git
```

### 2. Navigate to the Project Directory

```bash
cd BrainyBeam_tasks
```

### 3. Create a Virtual Environment

```bash
python -m venv .venv
```

### 4. Activate the Virtual Environment

For Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

### 5. Install Dependencies

```bash
pip install -r requirements.txt
```

### 6. Run the Week 01 Script

```bash
python run_week01_corrected.py
```

**Note:** The execution script expects the dataset files to be available in the project's `data/raw/` directory. If the dataset files are already present, the script verifies them rather than requiring another download.

## Reports and Documentation

The `reports/` directory contains generated outputs from dataset verification, preprocessing, and analysis.

The `docs/` directory contains supporting documentation, including attack mapping and network feature grouping.

These files provide transparency into the dataset preparation process and support reproducibility.

## Important Notes

- The original NSL-KDD training and testing partitions are preserved.
- The original attack names and difficulty levels are retained.
- Attack family labels are derived using a project-defined mapping convention.
- Unseen attack names in the testing dataset are documented separately.
- Dataset preparation and validation results should not be interpreted as machine learning model performance.
- The processed datasets are intended for subsequent network intrusion detection experiments.

## Author

**Jenil Soni**

M.Sc. Data Science

GitHub: [@jenilsoni25](https://github.com/jenilsoni25)

---

*Project: Brainy Beam – Explainable RAG Cybersecurity Assistant for Network Threat Detection*
