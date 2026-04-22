"""
conftest.py — shared pytest fixtures and configuration
"""

import pytest
import sys
from pathlib import Path

# Ensure project root is always on sys.path when running from the tests/ folder
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))
