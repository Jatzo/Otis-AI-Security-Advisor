"""Loads a script from scripts/ (or a folder such as eval/) as a module, for the tests of its parts.

The module is also put in sys.modules under its name, so code that looks it up there finds it.
"""

import importlib.util
import sys
from pathlib import Path
from types import ModuleType


def load_script(name: str, path: str | Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, Path(path))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module
