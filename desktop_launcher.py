"""PyInstaller entry point for the PySide6 desktop application."""

import multiprocessing

if __name__ == "__main__":
    # Must run first: the local AI parses files in a spawned worker, which in a packaged app is this same executable.
    multiprocessing.freeze_support()
    from guihguih_cyber.desktop import main

    main()
