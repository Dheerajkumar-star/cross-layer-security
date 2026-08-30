"""Configuration for application layer.

Minimal configuration constants for Week 3. Later this may load from
environment variables or configuration files.
"""

APP_NAME = "cross-layer-security-app"
DEBUG = True
DB_FILENAME = "app.db"
LOG_DIR = "logs"
SESSION_DURATION_SECONDS = 3600  # 1 hour default session lifetime
# Trusted DNSSEC-validating resolvers (used by app/dnssec.py). Order is
# system resolvers first, then these trusted validators as a fallback.
# Defaults are Cloudflare and Google public resolvers which commonly
# perform DNSSEC validation and set the AD bit when they validate.
TRUSTED_VALIDATING_RESOLVERS = ["1.1.1.1", "8.8.8.8"]
