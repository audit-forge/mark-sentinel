"""Spreadsheet-safe CSV cell handling."""
import json
import unicodedata


def csv_safe_cell(value):
    """Match server CSV formula protection without changing numeric values."""
    if value is None:
        return ''
    if isinstance(value, (int, float)):
        return value
    if not isinstance(value, str):
        value = json.dumps(value, ensure_ascii=False) if isinstance(value, (list, dict)) else str(value)
    pos = 0
    while pos < len(value) and (value[pos].isspace() or unicodedata.category(value[pos]) in ('Cc', 'Cf')):
        pos += 1
    if (pos and any(unicodedata.category(c) in ('Cc', 'Cf') for c in value[:pos])) or value[pos:pos + 1] in ('=', '+', '-', '@'):
        return "'" + value
    return value
