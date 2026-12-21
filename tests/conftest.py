import os

# UI tests must never open real windows or need a display.
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
