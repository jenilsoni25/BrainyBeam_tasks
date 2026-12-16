from pathlib import Path
import pandas as pd

MAPPING_PATH = Path(__file__).resolve().parents[1] / 'docs' / 'attack_mapping.csv'
ATTACK_MAP = dict(zip(pd.read_csv(MAPPING_PATH)['attack_name'], pd.read_csv(MAPPING_PATH)['attack_family']))
