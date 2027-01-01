"""Check the current Python environment, not compiled binaries or old releases."""

import importlib.metadata
import importlib.util
import os
import re
import sys


def main():
    try:
        found = []
        for distribution in importlib.metadata.distributions():
            name = distribution.metadata['Name']
            if not isinstance(name, str) or not name.strip():
                raise ValueError('installed distribution has no name')
            if re.sub(r'[-_.]+', '-', name).lower() in {'pillow', 'fpdf2'}:
                found.append(f'distribution {name}')
        for module in ('fpdf', 'PIL'):
            if importlib.util.find_spec(module) is not None:
                found.append(f'module {module}')
    except Exception as exc:
        print(f'PDF dependency inspection failed: {exc}', file=sys.stderr)
        return 1

    if found:
        print('Forbidden PDF dependencies detected: ' + ', '.join(found), file=sys.stderr)
        return 1
    print('No forbidden PDF dependencies detected.')
    return 0


if __name__ == '__main__':
    # Match imports from the application working directory as well as scripts/.
    sys.path.insert(0, os.getcwd())
    sys.exit(main())
