"""
base_target.py - Base Target Configuration

Purpose:
- Define common configuration for web application targets.
- Support different authorized web applications.
- Keep application-specific settings separate from the testing engine.
"""

from dataclasses import dataclass, field
from typing import Optional, Dict, Any


@dataclass
class TargetConfiguration:
    """
    Stores the configuration required to test a web application.
    """

    name: str
    target_url: str

    # Login configuration
    login_path: Optional[str] = None
    username_selector: Optional[str] = None
    password_selector: Optional[str] = None
    login_submit_selector: Optional[str] = None

    # Testing page configuration
    testing_page: Optional[str] = None
    input_selector: Optional[str] = None
    submit_selector: Optional[str] = None

    # Application-specific settings
    security_settings: Dict[str, Any] = field(default_factory=dict)

    # Additional application settings
    additional_settings: Dict[str, Any] = field(default_factory=dict)

    def get_testing_url(self) -> Optional[str]:
        """
        Return the configured testing page path.
        """
        return self.testing_page

    def has_login_configuration(self) -> bool:
        """
        Check whether the required login selectors are configured.
        """
        return all([
            self.login_path,
            self.username_selector,
            self.password_selector,
            self.login_submit_selector,
        ])

    def has_testing_configuration(self) -> bool:
        """
        Check whether the testing page and input selector are configured.
        """
        return all([
            self.testing_page,
            self.input_selector,
            self.submit_selector,
        ])

    def display_configuration(self) -> None:
        """
        Display target configuration without exposing credentials.
        """
        print("\n========== TARGET CONFIGURATION ==========")
        print(f"Application       : {self.name}")
        print(f"Target URL        : {self.target_url}")
        print(f"Login Path        : {self.login_path or 'Not configured'}")
        print(f"Testing Page      : {self.testing_page or 'Not configured'}")
        print(f"Input Selector    : {self.input_selector or 'Not configured'}")
        print(f"Submit Selector   : {self.submit_selector or 'Not configured'}")
        print(f"Login Configured  : {'Yes' if self.has_login_configuration() else 'No'}")
        print(f"Testing Configured: {'Yes' if self.has_testing_configuration() else 'No'}")
        print("==========================================")
