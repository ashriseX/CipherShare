"""What the page needs to know when it starts."""
from ... import __version__
from ...keys.passphrase import Passphrase
from ...keys.post_quantum_support import PostQuantumSupport
from ...limits import Limits
from .controller import Controller


class StateController(Controller):
    def routes(self):
        return {'state': self.state}

    def state(self, inputs):
        services = self.services
        return {
            'version': __version__,
            'post_quantum': {'available': PostQuantumSupport.available,
                             'library_version': PostQuantumSupport.library_version},
            'signing': {'available': PostQuantumSupport.signing_available},
            'engines': [self.describe_engine(engine) for engine in services.registry.all()],
            'limits': {'file_bytes': Limits.MAX_FILE_BYTES, 'package_bytes': Limits.MAX_PACKAGE_BYTES,
                       'key_file_bytes': Limits.MAX_KEY_FILE_BYTES,
                       'scan_bytes': Limits.MAX_SCAN_BYTES,
                       'passphrase_min': Passphrase.MIN_CHARS},
            'antivirus': {'available': services.antivirus.available, 'engine': services.antivirus.ENGINE},
            'share_window': services.share_host.supported and services.share_host.ready,
            'data_folder': str(services.key_store.folder),
        }
