"""The one error type CipherShare raises for problems a user can act on."""


class CipherShareError(ValueError):
    """A readable validation, decryption, or authentication error.

    Its message is written for the person using the program, so the interface
    can show it as it is.
    """
