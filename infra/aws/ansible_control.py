"""Compatibility entry point for the collector on MGMT."""

from collector.control import inventory, main, run_fleet

__all__ = ["inventory", "main", "run_fleet"]


if __name__ == "__main__":
    raise SystemExit(main())
