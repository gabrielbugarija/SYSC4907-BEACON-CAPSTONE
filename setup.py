"""Include the selected model and its decision policy in release wheels."""

from pathlib import Path
from runpy import run_path

from setuptools import setup
from setuptools.command.build_py import build_py


# Isolated wheel builds have setuptools but need not have pandas or joblib.
verification = run_path(str(Path(__file__).resolve().parent / "beacon/_verification.py"))


class BuildScorer(build_py):
    def run(self):
        super().run()
        if self.editable_mode:
            return

        source = Path(__file__).resolve().parent / "results/selective_2018_trial02"
        destination = Path(self.build_lib) / "beacon" / "_model"
        verification["package_release_model"](source, destination)


setup(cmdclass={"build_py": BuildScorer})
