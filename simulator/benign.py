"""Owner: B. Normal-activity generator.

Usage: python simulator/benign.py --profile office|compress|backup|copy
Makes normal activity busy (tar of big folders, rsync backup, mass copy) so that
false positives can be measured.
"""


def main() -> None:
    raise NotImplementedError


if __name__ == "__main__":
    main()
