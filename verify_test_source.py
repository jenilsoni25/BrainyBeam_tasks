
import pandas as pd
from pathlib import Path

path = Path("data/raw/KDDTest+.txt")

df = pd.read_csv(path, header=None)

print("Dataset shape:", df.shape)
print("\nMissing values:", df.isnull().sum().sum())

print("\nAttack label distribution:")
print(df.iloc[:, 41].value_counts().head(15))

print("\nDifficulty level sample:")
print(df.iloc[:, 42].head())
