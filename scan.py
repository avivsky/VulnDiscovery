"""Entry point for running VulnDetector directly."""

import sys

from vuln_detector.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
