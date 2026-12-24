"""The calls the page can make."""
from ..errors import CipherShareError
from .controllers import (FileController, KeyController, LabController, ReportController,
                          ScanController, ShareController, StateController)
from .inputs import Inputs
from .services import Services


class Api:
    """Maps a route name to the controller method that answers it."""

    CONTROLLERS = (StateController, KeyController, FileController, ScanController, ShareController,
                   LabController, ReportController)

    def __init__(self, services: Services):
        self.services = services
        self._routes = {}
        for controller in self.CONTROLLERS:
            self._routes.update(controller(services).routes())

    def has(self, name) -> bool:
        return name in self._routes

    def names(self) -> list:
        return sorted(self._routes)

    def call(self, name, payload) -> dict:
        if name not in self._routes:
            raise CipherShareError('Unknown request.')
        return self._routes[name](Inputs(payload))
