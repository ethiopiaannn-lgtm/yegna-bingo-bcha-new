[project]
name = "yegna-cloudflare"
version = "1.0.0"
description = "Yegna Bingo Flask application deployed on Cloudflare Workers with Hyperdrive"
requires-python = ">=3.13"
dependencies = [
    "Flask>=3.0,<4.0",
    "pg8000>=1.31.8,<2.0",
]

[dependency-groups]
dev = [
    "workers-py",
    "workers-runtime-sdk",
]
