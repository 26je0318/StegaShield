
import importlib
import inspect
import pkgutil

from core.plugin_interface import BasePlugin


class PluginManager:

    def __init__(self):
        self.plugins = {}

    def discover_plugins(self):
        """Automatically discover and load plugins."""

        self.plugins.clear()

        package = importlib.import_module("plugins")

        for module_info in pkgutil.iter_modules(package.__path__):
            module_name = f"plugins.{module_info.name}"
            module = importlib.import_module(module_name)

            for _, obj in inspect.getmembers(module, inspect.isclass):
                if (
                    issubclass(obj, BasePlugin)
                    and obj is not BasePlugin
                    and obj.__module__ == module_name
                ):
                    plugin = obj()

                    for extension in plugin.supported_formats():
                        key = extension.lower()

                        if not key.startswith("."):
                            key = "." + key

                        if key in self.plugins:
                            raise ValueError(f"Duplicate plugin for {key}")

                        self.plugins[key] = plugin

        return self.plugins

    def get_plugin(self, extension):
        """Return the plugin for a given extension."""

        extension = extension.lower()

        if not extension.startswith("."):
            extension = "." + extension

        return self.plugins.get(extension)
