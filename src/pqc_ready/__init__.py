"""pqc-ready: post-quantum cryptography readiness scanner for AWS accounts and organizations."""

__version__ = "0.1.0"


def main() -> None:
    from pqc_ready.cli import app

    app()
