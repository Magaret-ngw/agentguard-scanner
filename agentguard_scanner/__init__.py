"""AgentGuard – moteur d'analyse des dépendances (bloc Scanner, Magaret).

    from agentguard_scanner import scan_command, scan_project
    scan_command("pip install reqeusts")
    scan_project("/chemin/projet")
"""

__version__ = "0.3.0"

from .core import SCANNER_VERSION, scan_command, scan_package, scan_project  # noqa: E402
from .parser import PackageRef, parse_install_command  # noqa: E402

__all__ = ["scan_command", "scan_package", "scan_project", "parse_install_command", "PackageRef",
           "SCANNER_VERSION", "__version__"]
