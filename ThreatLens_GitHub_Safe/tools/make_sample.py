
import sys
import pandas as pd
from pathlib import Path

PER_CLASS_CAP = 2500


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else "data/full_malicious_phish.csv"
    df = pd.read_csv(src)
    df["type"] = df["type"].str.strip().str.lower()

    parts = []
    for cls, group in df.groupby("type"):
        n = min(PER_CLASS_CAP, len(group))
        parts.append(group.sample(n=n, random_state=7))

    sample = pd.concat(parts).sample(frac=1, random_state=7).reset_index(drop=True)

    out = Path("data/uploads/sample_urls.csv")
    out.parent.mkdir(parents=True, exist_ok=True)
    sample.to_csv(out, index=False)
    print(f"Wrote {len(sample)} rows to {out}")
    print(sample["type"].value_counts())


if __name__ == "__main__":
    main()
