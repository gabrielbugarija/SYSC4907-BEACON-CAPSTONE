"""Create or reuse the checkout's virtual environment and install BEACON for editing."""

from pathlib import Path
import subprocess
import sys
import venv


def main() -> None:
    if sys.version_info < (3, 11):
        raise SystemExit("BEACON requires Python 3.11 or newer.")

    root = Path(__file__).resolve().parent
    environment = root / ".venv"
    executable = environment / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
    if not executable.is_file():
        venv.create(environment, with_pip=True)
    subprocess.run([str(executable), "-m", "pip", "install", "-e", ".[dev]"], cwd=root, check=True)
    print("Developer install ready. From the repository root, run:")
    print(f"{executable.relative_to(root)} -m unittest discover -s tests")


if __name__ == "__main__":
    main()
