"""Sending a package or a public key to somebody."""
import webbrowser

from ...errors import CipherShareError
from ...filename import FileName
from ...keys.public_key_file import PublicKeyFile
from ...packages.package import Package
from ...sharing.whatsapp_link import WhatsAppLink
from .controller import Controller


class ShareController(Controller):
    """Only two kinds of file can reach the share window: an encrypted package
    and a public key. Both are checked here first, so neither a plain file nor
    a private key can be offered to another app by mistake."""

    def routes(self):
        return {'share': self.share, 'open-chat': self.open_chat}

    def share(self, inputs):
        kind = inputs.choice('kind', ('package', 'public_key'))
        if kind == 'package':
            text = inputs.package_text()
            package = Package.parse(text)
            name = FileName.safe(inputs.text('name', '', limit=400),
                                 package.original_name + Package.EXTENSION + '.txt')
            if not name.lower().endswith(('.cshare', '.cshare.txt')):
                name += Package.EXTENSION + '.txt'
            data = text.encode('utf-8')
            description = 'Encrypted with CipherShare'
        else:
            public = self.services.key_store.find_public(inputs.fingerprint())
            if public is None:
                raise CipherShareError('Unknown key.')
            name = FileName.safe(public.owner.replace(' ', '_'), 'key') + PublicKeyFile.EXTENSION + '.txt'
            data = PublicKeyFile.to_bytes(public)
            description = f'CipherShare public key of {public.owner}'
        anchor = inputs.mapping('anchor')
        position = {'x': anchor.integer('x', 0), 'y': anchor.integer('y', 0)} if anchor else None
        self.services.share_host.share(name, data, description, position)
        self.services.log.add('share', 'share window', len(data), details=kind.replace('_', ' '))
        return {'shared': name}

    def open_chat(self, inputs):
        """Open one WhatsApp chat by number. The link carries no file and no message."""
        url = WhatsAppLink.url(inputs.text('number', '', limit=40))
        if not webbrowser.open(url):
            raise CipherShareError('Could not open WhatsApp. Open the chat yourself and attach the saved package.')
        return {'opened': url}
