import pandas as pd

df = pd.read_csv(
    "data/raw/KDDTest+.txt",
    sep="\t",
    header=None
)

print("Shape:", df.shape)

print("\nAttack label counts:")
print(df.iloc[:, 41].value_counts().to_string())

print("\nRows containing 'attack':")
print(
    df[df.iloc[:, 41].astype(str).str.strip().str.lower() == "attack"]
    .iloc[:, -3:]
    .head(10)
)