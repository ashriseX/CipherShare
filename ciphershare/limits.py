"""Size limits shared by every part of the program."""


class Limits:
    """Upper bounds that keep hostile or mistaken input from exhausting memory."""

    MAX_FILE_BYTES = 8 * 1024 * 1024        # a file to encrypt
    MAX_PACKAGE_BYTES = 20 * 1024 * 1024    # a .cshare package (base64 inside JSON)
    MAX_KEY_FILE_BYTES = 16 * 1024          # a .cspub or .cskey file
    MAX_HEADER_BYTES = 4096                 # canonical package header
    MAX_NAME_CHARS = 120                    # original file name kept in a header
    MAX_SCAN_BYTES = 20 * 1024 * 1024       # a received file to check before opening
