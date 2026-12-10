
"""
webgoat_target.py - OWASP WebGoat Target Configuration

Purpose:
- Store WebGoat-specific application settings.
- Provide a reusable WebGoat target configuration.
- Keep WebGoat settings separate from the shared testing engine.
- Provide default settings for the Stored Cross-Site Scripting lesson.

Security:
- Supports authorized localhost testing only.
- Does not store login credentials.
- Uses configurable lesson paths and input selectors.
"""

from .base_target import TargetConfiguration


def create_webgoat_target(target_url):
    """
    Create and return a WebGoat target configuration.

    The testing page can be customized later through
    the XSS-PG testing page configuration.
    """

    return TargetConfiguration(
        name="WebGoat",
        target_url=target_url,

        # WebGoat login configuration
        login_path="/WebGoat/start.mvc",

        # The username and lesson URL can be customized
        # by the user through the testing page settings
        testing_page="/WebGoat/start.mvc",

        # Stored XSS form selectors
        input_selector="input[name='successMessage']",
        submit_selector="input[name='submitMessage']",

        additional_settings={
            "application_type": "Web Application Security Training Lab",
            "supported_testing": [
                "Stored XSS lesson form interaction",
            ],
        },
    )
