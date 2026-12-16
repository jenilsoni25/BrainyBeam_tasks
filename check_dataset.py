import pandas as pd

file_path = "data/raw/KDDTrain+.txt"

df = pd.read_csv(
    file_path,
    sep="\t",
    header=None
)

print("Dataset shape:", df.shape)

print("\nFirst 5 records:")
print(df.head())

print("\nMissing values per column:")
print(df.isnull().sum())

print("\nNumber of columns:")
print(len(df.columns))

print("\nLast two columns:")
print(df.iloc[:, -2:].tail())