
"""
target_manager.py - Target Configuration Manager

Purpose:
- Manage available target configurations.
- Allow users to select DVWA, WebGoat or a custom application.
- Return the selected TargetConfiguration.
"""

from .dvwa_target import create_dvwa_target
from .webgoat_target import create_webgoat_target
from .custom_target import create_custom_target
from .base_target import TargetConfiguration


class TargetManager:
    """
    Selects and manages web application target configurations.
    """

    def __init__(self):
        self.current_target = None

    def create_target(
        self,
        target_type: str,
        target_url: str,
    ) -> TargetConfiguration:
        """
        Create a target configuration based on the selected type.
        """

        target_type = target_type.strip().lower()

        if target_type == "dvwa":
            self.current_target = create_dvwa_target(target_url)

        elif target_type == "webgoat":
            self.current_target = create_webgoat_target(target_url)

        elif target_type == "custom":
            self.current_target = create_custom_target(
                target_url=target_url,
                name="Custom Application",
            )

        else:
            raise ValueError(
                f"Unsupported target type: {target_type}"
            )

        return self.current_target

    def display_target_options(self) -> None:
        """
        Display available target configuration options.
        """

        print("\n" + "=" * 55)
        print("                    CONFIGURE TARGET")
        print("=" * 55)
        print("[1] DVWA Target")
        print("[2] OWASP WebGoat Target")
        print("[3] Custom Web Target")
        print("[B] Back")
        print("-" * 55)

    def display_current_target(self) -> None:
        """
        Display the current target configuration.
        """

        if self.current_target is None:
            print("\n[!] No target has been configured.")
            return

        self.current_target.display_configuration()
