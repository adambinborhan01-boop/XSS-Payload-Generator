"""
dvwa_target.py - DVWA Target Configuration

Purpose:
- Store DVWA-specific application settings.
- Provide a reusable DVWA target configuration.
- Keep DVWA settings separate from the shared testing engine.
"""

from .base_target import TargetConfiguration


def create_dvwa_target(target_url):
    """
    Create and return a DVWA target configuration.
    """

    return TargetConfiguration(
        name="DVWA",
        target_url=target_url,

        # DVWA login configuration
        login_path="/login.php",
        username_selector="input[name='username']",
        password_selector="input[name='password']",
        login_submit_selector="input[name='Login']",

        # DVWA Reflected XSS testing configuration
        testing_page="/vulnerabilities/xss_r/",
        input_selector="input[name='name']",
        submit_selector="input[type='submit']",

        # DVWA-specific security configuration
        security_settings={
            "supported": True,
            "setting_name": "security",
            "configuration_page": "/security.php",
            "selector": "select[name='security']",
            "submit_selector": "input[name='seclev_submit']",
            "available_levels": [
                "low",
                "medium",
                "high",
                "impossible",
            ],
            "default_level": "low",
            "requires_user_confirmation": True,
            "automatic_configuration": False,
        },

        additional_settings={
            "application_type": "Web Application Security Testing Lab",
            "supported_testing": [
                "Reflected XSS",
            ],
        },
    )
