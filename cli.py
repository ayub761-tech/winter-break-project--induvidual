import argparse
import csv
import json
import sys
from pathlib import Path
from typing import List

from detector import score_url


def load_urls_from_file(file_path: Path) -> List[str]:
    urls: List[str] = []
    if not file_path.exists():
        raise FileNotFoundError(f"Input file not found: {file_path}")

    if file_path.suffix.lower() == ".csv":
        with file_path.open("r", encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            if reader.fieldnames and "url" in [h.lower() for h in reader.fieldnames]:
                url_col = next(h for h in reader.fieldnames if h.lower() == "url")
                for row in reader:
                    val = (row.get(url_col) or "").strip()
                    if val:
                        urls.append(val)
            else:
                f.seek(0)
                for row in csv.reader(f):
                    if row and row[0].strip() and row[0].strip().lower() != "url":
                        urls.append(row[0].strip())
    else:
        for line in file_path.read_text(encoding="utf-8").splitlines():
            cleaned = line.strip()
            if cleaned and not cleaned.startswith("#"):
                urls.append(cleaned)

    return list(dict.fromkeys(urls))


def main() -> int:
    parser = argparse.ArgumentParser(description="Phishing URL Detection CLI")
    parser.add_argument("url", nargs="?", help="Single URL to inspect")
    parser.add_argument("-f", "--file", type=Path, help="Path to .txt or .csv file containing URLs")
    parser.add_argument("-o", "--output", type=Path, help="Optional output path (.json or .csv)")
    args = parser.parse_args()

    targets: List[str] = []
    if args.url:
        targets.append(args.url.strip())
    if args.file:
        targets.extend(load_urls_from_file(args.file))

    if not targets:
        parser.print_help()
        return 1

    results = [score_url(u) for u in targets]

    for res in results:
        print(f"URL      : {res['url']}")
        print(f"Verdict  : {res['verdict']} ({res['risk_level']} | Score: {res['risk_score']}/100)")
        if res["reasons"]:
            print("Indicators:")
            for r in res["reasons"]:
                print(f"  - {r}")
        else:
            print("Indicators: None")
        print("-" * 60)

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        if args.output.suffix.lower() == ".json":
            args.output.write_text(json.dumps(results, indent=2), encoding="utf-8")
        elif args.output.suffix.lower() == ".csv":
            with args.output.open("w", encoding="utf-8", newline="") as f:
                writer = csv.writer(f)
                writer.writerow(["url", "hostname", "risk_score", "risk_level", "verdict", "reasons"])
                for r in results:
                    writer.writerow([
                        r["url"],
                        r["hostname"],
                        r["risk_score"],
                        r["risk_level"],
                        r["verdict"],
                        " | ".join(r["reasons"]),
                    ])
        else:
            print("Unsupported output extension. Use .json or .csv", file=sys.stderr)
            return 1
        print(f"Saved report to {args.output}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
