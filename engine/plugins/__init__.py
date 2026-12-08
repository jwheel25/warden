from .apt_periodic_download import AptPeriodicDownloadPlugin
from .file_contains import FileContainsPlugin
from .idle_lock import IdleLockPlugin
from .package_installed import PackageInstalledPlugin
from .pwquality_minlen import PwqualityMinlenPlugin
from .service_state import ServiceStatePlugin
from .shell_check import ShellCheckPlugin
from .tpm_disk_encryption import TpmDiskEncryptionPlugin

# Registry mapping manifest `type:` values to plugin instances.
# Adding a new declaration type = write a plugin module + one line here.
PLUGIN_REGISTRY = {
    AptPeriodicDownloadPlugin.type_name: AptPeriodicDownloadPlugin(),
    FileContainsPlugin.type_name: FileContainsPlugin(),
    IdleLockPlugin.type_name: IdleLockPlugin(),
    PackageInstalledPlugin.type_name: PackageInstalledPlugin(),
    PwqualityMinlenPlugin.type_name: PwqualityMinlenPlugin(),
    ServiceStatePlugin.type_name: ServiceStatePlugin(),
    ShellCheckPlugin.type_name: ShellCheckPlugin(),
    TpmDiskEncryptionPlugin.type_name: TpmDiskEncryptionPlugin(),
}
