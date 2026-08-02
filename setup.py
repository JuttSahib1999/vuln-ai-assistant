from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name="vuln-ai-assistant",
    version="1.0.0",
    author="Abdul Muqeet Tabraiz",
    author_email="your.email@example.com",
    description="AI-Powered CVE Vulnerability Analysis Tool",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/JuttSahib1999/vuln-ai-assistant",
    packages=find_packages(),
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Development Status :: 5 - Production/Stable",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
    ],
    python_requires=">=3.8",
    install_requires=[
        "requests>=2.28.0",
        "rich>=13.0.0",
        "pyyaml>=6.0",
        "colorama>=0.4.6",
    ],
    entry_points={
        "console_scripts": [
            "vuln-ai=vuln_ai:main",
        ],
    },
)