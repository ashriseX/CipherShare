"""Helpers shared by the tests."""
import base64
import json
from pathlib import Path

from ciphershare.codec import Codec

FIXTURE_FILE = Path(__file__).parent / 'fixtures' / 'legacy_packages.json'
PASSPHRASE = 'test-only passphrase'

ENGLISH = (
    'It was a bright cold day in the middle of the year, and the people of the town were going about '
    'their business with the quiet purpose that comes from long habit. The baker had opened his shop '
    'before the sun was up, and the smell of fresh bread drifted along the street to the place where '
    'the children waited for the school to open. Nothing in that ordinary morning suggested that the '
    'letter which had arrived with the first post would change the plans of everyone in the house. '
    'The old clerk read it twice, folded it with great care, and then sat for a long while looking at '
    'the wall, thinking about what he ought to do and whether there was anyone he could tell.\n')


def flip(value: str, position: int = 0) -> str:
    """Base64 text with one bit changed in the byte at ``position``."""
    data = bytearray(Codec.unb64(value))
    data[position % len(data)] ^= 0x01
    return Codec.b64(bytes(data))


def as_file(document) -> bytes:
    """What a receiver actually gets: the package or key document as file bytes."""
    return json.dumps(document, ensure_ascii=False, indent=2).encode('utf-8')


def load_fixture() -> dict:
    fixture = json.loads(FIXTURE_FILE.read_text(encoding='utf-8'))
    fixture['text'] = base64.b64decode(fixture['text_b64'])
    fixture['binary'] = base64.b64decode(fixture['binary_b64'])
    return fixture
