# Changelog

## [1.0.0] - 2026-08-02

### Added

* Initial release of VulnAI Assistant
* Real-time CVE lookup from NVD API
* AI-powered vulnerability impact analysis
* Multiple output formats (Console, JSON, HTML)
* Batch CVE processing capability
* Comprehensive remediation guidance
* Risk assessment with exploitation factors
* Affected systems identification
* Colorful console output with Rich library
* Professional HTML report generation
* JSON report export functionality
* Configurable settings via YAML
* NVD API key support for higher rate limits
* Unit tests for core components
* Windows 10/11 compatibility

### Features

* CVSS v3.1, v3.0, and v2.0 metric extraction
* Vulnerability pattern detection (RCE, SQLi, XSS, DoS, etc.)
* System identification (Windows, Linux, macOS, Cloud, etc.)
* Risk factor analysis
* Prioritized remediation recommendations
* Reference URL extraction
* Rate limit handling with retry logic

### Security

* Input validation for CVE IDs
* Secure API communication
* No data storage or logging of sensitive information
* Environment variable support for API keys