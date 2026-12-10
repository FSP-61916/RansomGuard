import os
import tempfile

os.environ.setdefault("RANSOMGUARD_DATA_DIR", tempfile.mkdtemp(prefix="rg_data_"))  # keep tests away from the real data folder
