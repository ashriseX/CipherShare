"""Start CipherShare:  python run.py   (or double-click CipherShare.pyw)"""

import sys


def tell(message: str):
    """Say something to the person starting the program: in the console when
    there is one, otherwise (started from CipherShare.pyw) in a message box."""
    if sys.stdout is not None:
        print(message)
    elif sys.platform == 'win32':
        import ctypes
        ctypes.windll.user32.MessageBoxW(None, message, 'CipherShare', 0x40)


def main() -> int:
    try:
        import cryptography  # noqa: F401
    except ImportError:
        tell('CipherShare needs the "cryptography" package. Install it with:\n\n'
             '    python -m pip install --upgrade cryptography\n')
        return 1
    from ciphershare import CipherShareError
    from ciphershare.application import Application
    try:
        return Application.main()
    except (OSError, CipherShareError) as problem:
        tell(f'CipherShare could not start.\n\n{problem}')
        return 1


if __name__ == '__main__':
    sys.exit(main())
