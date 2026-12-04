"""
custom_target.py - Custom Web Application Configuration

Purpose:
- Allow users to configure different authorized web applications.
- Support application-specific login and testing settings.
- Avoid assuming that every application uses DVWA settings.
"""

from typing import Optional, Dict, Any

from .base_target import TargetConfiguration


def create_custom_target(
    target_url: str,
    name: str = "Custom Application",
    login_path: Optional[str] = None,
    username_selector: Optional[str] = None,
    password_selector: Optional[str] = None,
    login_submit_selector: Optional[str] = None,
    testing_page: Optional[str] = None,
    input_selector: Optional[str] = None,
    submit_selector: Optional[str] = None,
    additional_settings: Optional[Dict[str, Any]] = None,
):
    """
    Create a custom target configuration.

    Users provide the settings that match their own application.
    """

    return TargetConfiguration(
        name=name,
        target_url=target_url,

        # Optional login configuration
        login_path=login_path,
        username_selector=username_selector,
        password_selector=password_selector,
        login_submit_selector=login_submit_selector,

        # Testing page configuration
        testing_page=testing_page,
        input_selector=input_selector,
        submit_selector=submit_selector,

        # Custom applications have no assumed security settings
        security_settings={},

        # Additional user-defined settings
        additional_settings=additional_settings or {},
    )
