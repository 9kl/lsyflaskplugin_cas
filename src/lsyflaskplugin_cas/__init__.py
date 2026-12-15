"""CAS login, session linkage and one-hop delegation for Flask."""
from .core import Interface as CasPlugin
from .hooks import CasPluginHooks

__all__ = ["CasPlugin", "CasPluginHooks"]
