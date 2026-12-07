from .file_contains import FileContainsPlugin
from .package_installed import PackageInstalledPlugin
from .service_state import ServiceStatePlugin
from .shell_check import ShellCheckPlugin
from .tpm_disk_encryption import TpmDiskEncryptionPlugin

# Registry mapping manifest `type:` values to plugin instances.
# Adding a new declaration type = write a plugin module + one line here.
PLUGIN_REGISTRY = {
    FileContainsPlugin.type_name: FileContainsPlugin(),
    PackageInstalledPlugin.type_name: PackageInstalledPlugin(),
    ServiceStatePlugin.type_name: ServiceStatePlugin(),
    ShellCheckPlugin.type_name: ShellCheckPlugin(),
    TpmDiskEncryptionPlugin.type_name: TpmDiskEncryptionPlugin(),
}
