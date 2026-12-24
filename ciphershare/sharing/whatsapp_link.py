"""WhatsApp click-to-chat links."""
import re

from ..errors import CipherShareError


class WhatsAppLink:
    """Builds the official link that opens one chat. It carries no file and no
    message; attaching and sending stay with the user."""

    BASE = 'https://wa.me/'

    @staticmethod
    def normalize(number) -> str:
        digits = re.sub(r'[\s()+-]', '', str(number).strip())
        if not re.fullmatch(r'[1-9][0-9]{7,14}', digits):
            raise CipherShareError('Enter a WhatsApp number with country code, e.g. +923001234567.')
        return digits

    @classmethod
    def url(cls, number) -> str:
        return cls.BASE + cls.normalize(number)
