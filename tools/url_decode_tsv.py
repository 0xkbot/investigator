"""URL-decode one TSV column; see tools/README.md for the file format contract."""

import argparse
import csv
from pathlib import Path
from urllib.parse import unquote


def main():
    parser = argparse.ArgumentParser(description="URL-decode one column of a UTF-8 TSV file.")
    parser.add_argument("input", type=Path, help="Input TSV file")
    parser.add_argument("column", type=int, help="Column number, starting at 1")
    parser.add_argument("output", type=Path, help="Output TSV file (overwritten if it exists)")
    args = parser.parse_args()
    if args.column < 1:
        parser.error("column must be at least 1")
    try:
        if args.input.resolve() == args.output.resolve() or (
            args.output.exists() and args.input.samefile(args.output)
        ):
            parser.error("input and output must be different files")
        with args.input.open("r", encoding="utf-8-sig", newline="") as source:
            with args.output.open("w", encoding="utf-8", newline="") as destination:
                writer = csv.writer(destination, delimiter="\t", lineterminator="\r\n")
                for row in csv.reader(source, delimiter="\t"):
                    if len(row) >= args.column:
                        row[args.column - 1] = unquote(row[args.column - 1], errors="strict")
                    writer.writerow(row)
    except (OSError, UnicodeError, csv.Error) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")


if __name__ == "__main__":
    main()
