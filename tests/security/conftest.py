import sys
import types

# The tests use the installed broker code, exactly what runs on the machine.
sys.path.insert(0, "/usr/lib/tuxbutler")


def _root_client(path):
    from tuxbutler.client import Client
    return Client(str(path), timeout=30)


sys.modules["tuxbutler_client_root"] = types.SimpleNamespace(root_client=_root_client)
