from sigma.conversion.base import Backend
from sigma.plugins import InstalledSigmaPlugins

import sigma.backends.rsigma as module


def test_backend_is_discovered():
    plugins = InstalledSigmaPlugins.autodiscover()
    assert plugins.backends["rsigma"].__name__ == "RSigmaBackend"
    assert plugins.backends["rsigma"] is module.RSigmaBackend


def test_module_exports_only_backends():
    classes = [value for value in module.__dict__.values() if isinstance(value, type)]
    backends = {value for value in classes if issubclass(value, Backend)}
    assert backends == {
        module.RSigmaBackend,
        module.RSigmaFibratusBackend,
        module.RSigmaLynxDBBackend,
        module.RSigmaPostgresBackend,
    }
