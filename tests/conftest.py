"""Runs every test from the repository root, wherever pytest was started.

Many tests open files by a path relative to the root, such as scripts/check_eval_frozen.py or
eval/questions.jsonl. Started from another folder they failed at collection. The folder is changed
here, once, before any test module is imported.
"""

import os
from pathlib import Path

os.chdir(Path(__file__).resolve().parent.parent)
