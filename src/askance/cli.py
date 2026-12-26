"""Command line entry point."""

import argparse
from collections.abc import Sequence
from importlib.metadata import version


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="askance",
        description="Was this Defender alert caused by an AI coding agent, and was it expected?",
    )
    parser.add_argument("--version", action="version", version=f"askance {version('askance')}")
    # Commands are added phase by phase. Until then there is nothing to run.
    parser.parse_args(argv)
    parser.error("a command is required")
