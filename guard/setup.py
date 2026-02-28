from setuptools import setup, find_packages

setup(
    name="guard-runtime",
    version="1.0.0",
    description="Agent Runtime Governance — Safety layer for OpenClaw and local AI agents",
    author="GUARD",
    python_requires=">=3.10",
    packages=find_packages(),
    install_requires=[
        "fastapi>=0.100",
        "uvicorn>=0.20",
        "httpx>=0.24",
        "aiofiles>=23.0",
        "pydantic>=2.0",
        "watchdog>=3.0",
    ],
    extras_require={
        "dev": [
            "pytest>=7",
            "pytest-asyncio>=0.21",
            "httpx>=0.24",
        ],
    },
    entry_points={
        "console_scripts": [
            "guard=guard.api.server:main",
        ],
    },
)
