
from pathlib import Path

files = [
    "data/raw/KDDTrain+.txt",
    "data/raw/KDDTest+.txt"
]

for filename in files:
    path = Path(filename)

    print(f"\n--- {path.name} ---")

    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for i in range(2):
            line = f.readline().rstrip("\r\n")

            print(
                f"Line {i+1}: "
                f"TABS={line.count(chr(9))}, "
                f"COMMAS={line.count(',')}, "
                f"FIELDS_BY_COMMA={len(line.split(','))}, "
                f"FIELDS_BY_TAB={len(line.split(chr(9)))}"
            )

