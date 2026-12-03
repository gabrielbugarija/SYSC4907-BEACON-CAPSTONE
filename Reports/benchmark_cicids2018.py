"""Compatibility launcher for the CIC-IDS2018 evaluation benchmark."""

from pathlib import Path
import runpy


def main():
    script = Path(__file__).resolve().parents[1] / "src/evaluation/benchmark_cicids2018.py"
    runpy.run_path(str(script), run_name="__main__")


if __name__ == "__main__":
    main()
