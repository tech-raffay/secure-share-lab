"""Launch the Secure Share Lab desktop app."""

from argparse import ArgumentParser
from pathlib import Path
import os
import sqlite3
import sys

from PySide6.QtWidgets import QApplication, QMessageBox

from secure_share.security import ShareError
from secure_share.store import Store
from secure_share.ui import Window, apply_theme


def main():
    parser = ArgumentParser(description=__doc__)
    default_directory = Path(os.environ.get('LOCALAPPDATA', Path.home())) / 'Secure Share Lab'
    parser.add_argument('--data-dir', type=Path, default=default_directory)
    options = parser.parse_args()
    app = QApplication([sys.argv[0]])
    apply_theme(app)
    try:
        window = Window(Store(options.data_dir))
    except (OSError, ValueError, sqlite3.Error, ShareError) as error:
        QMessageBox.critical(None, 'Secure Share Lab', f'Could not open the local workspace.\n\n{error}')
        return 1
    window.show()
    return app.exec()


if __name__ == '__main__':
    sys.exit(main())
