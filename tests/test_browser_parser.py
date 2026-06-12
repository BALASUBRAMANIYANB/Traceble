import pytest
import tempfile
import os
from parsers.browser_parser import parse_browser

def test_parse_browser_basic_functionality():
    """Test basic browser parsing functionality"""
    events = parse_browser()
    assert isinstance(events, list)

def test_parse_browser_handles_errors():
    """Test that browser parsing handles errors gracefully"""
    # The function should not crash even if browser data is not accessible
    events = parse_browser()
    assert isinstance(events, list)
