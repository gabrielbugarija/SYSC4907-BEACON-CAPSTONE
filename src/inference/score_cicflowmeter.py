"""Compatibility entry point for the original BEACON batch scorer."""

from beacon.csv import METADATA_COLUMNS, main, score_flows

__all__ = ["METADATA_COLUMNS", "main", "score_flows"]


if __name__ == "__main__":
    main()
