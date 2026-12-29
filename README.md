# NexTLD — Global Domain Intelligence Platform

## Project Overview

Build a professional, scalable, and intelligent domain discovery and expiration monitoring platform called **NexTLD**.

NexTLD aims to discover domain names from multiple publicly accessible internet data sources, retrieve their registration information, identify their expiration dates, and monitor domains that are approaching expiration.

The primary objective is to identify domains expiring within the next 30 days, while providing a centralized dashboard for domain intelligence, monitoring, analysis, and reporting.

**Tagline:** Discover. Analyze. Monitor.

## 1. Technology Stack

- Operating System: Windows 10/11
- Programming Language: Python 3
- Backend Engine: Python
- Domain Information Protocol: RDAP
- Domain Discovery: Certificate Transparency logs and additional public sources
- Database: MySQL
- Frontend: HTML, CSS, JavaScript
- Dashboard Backend: PHP
- API Communication: REST APIs / JSON
- Automation: Python scheduled scanning
- Development Environment: VS Code

## 2. Core Features

### A. Global Domain Discovery

Discover domain names through multiple public sources, including:

- Certificate Transparency logs
- Public domain datasets
- Other legally accessible domain discovery sources
- Future integration with additional data providers

Support multiple domain extensions (TLDs), including:

- .com
- .org
- .net
- .info
- .biz
- .io
- .dev
- .app
- .pk
- Other supported TLDs

The platform should support dynamically discovering available TLDs rather than relying entirely on a hardcoded list.

Important: Do not claim that every registered domain worldwide can be discovered. Maintain source attribution and transparent coverage information.

### B. RDAP Intelligence Engine

Build an automated RDAP lookup engine.

Requirements:

1. Download official IANA RDAP bootstrap information.
2. Identify the correct RDAP server based on the domain's TLD.
3. Query the appropriate RDAP endpoint.
4. Retrieve available domain registration information.
5. Extract expiration, registration, and last-updated dates.
6. Extract registrar, nameservers, and domain status when available.
7. Handle unsupported TLDs, missing data, timeouts, and server errors.
8. Store raw and parsed information where appropriate.

### C. Domain Expiration Monitoring

This is the central feature of NexTLD.

The platform should:

- Calculate days remaining until expiration.
- Identify domains expiring within 30 days.
- Identify domains expiring within 7 days.
- Identify domains expiring within 24 hours.
- Identify already-expired domains.
- Recheck domains periodically.
- Track historical expiration information when available.
- Avoid treating missing or unverified expiration dates as confirmed dates.

### D. Domain Intelligence Dashboard

Build a professional, modern dashboard using PHP, HTML, CSS, and JavaScript.

Dashboard sections:

1. Overview
2. All Discovered Domains
3. Expiring Within 30 Days
4. Expiring Within 7 Days
5. Expired Domains
6. Domain Search
7. Domain Details
8. TLD Statistics
9. Discovery Sources
10. Scan History
11. System Settings

Display useful statistics:

- Total discovered domains
- Total successfully analyzed domains
- Domains expiring within 30 days
- Domains expiring within 7 days
- Expired domains
- Supported TLDs
- Successful and failed RDAP lookups

### E. Database System

Use MySQL to store:

- Domains
- TLD information
- RDAP records
- Expiration dates
- Registrar information
- Nameservers
- Discovery sources
- Scan history
- Error logs
- Historical changes

Design the database with appropriate indexes, relationships, and duplicate prevention.

### F. Automated Scanning

Develop an automated scanning system that:

- Discovers new domains.
- Checks their RDAP information.
- Identifies expiration dates.
- Updates existing records.
- Detects changes.
- Avoids unnecessary repeated requests.
- Respects registry rate limits and service policies.
- Records scan results and errors.

## 3. Software Architecture

Separate the project into independent modules.

**Python Engine**
- RDAP bootstrap
- RDAP client
- RDAP parser
- TLD discovery
- Certificate Transparency discovery
- Domain discovery manager
- Expiration checker
- Expiration filter
- Database integration
- Scheduler

**PHP Dashboard**
- Overview dashboard
- Domain management
- Expiration monitoring
- Domain search
- Statistics
- Settings

**MySQL Database**
- Structured domain records
- Discovery information
- RDAP results
- Scan history
- System logs

## 4. Reliability and Security

The application should follow professional development practices:

- Modular and reusable code
- Proper exception handling
- Input validation
- Secure database queries
- Environment variables for secrets
- Logging and monitoring
- Duplicate detection
- API rate limiting
- Configurable scanning intervals
- Unit and integration testing
- Clear documentation

## 5. Development Roadmap

Develop the application incrementally.

**Phase 1 — RDAP Engine**
- IANA bootstrap integration
- Automatic RDAP server selection
- RDAP client
- JSON parser
- Expiration date extraction
- Domain lookup testing

**Phase 2 — Domain Discovery**
- Certificate Transparency integration
- TLD discovery
- Domain collection
- Duplicate filtering

**Phase 3 — Expiration Intelligence**
- Expiration calculations
- 30-day filtering
- 7-day filtering
- Expiration status classification
- Historical tracking

**Phase 4 — Database**
- MySQL configuration
- Database schema
- Domain storage
- Scan history
- Automated updates

**Phase 5 — Dashboard**
- PHP backend
- Modern responsive interface
- Domain tables
- Expiration statistics
- Search and filtering

**Phase 6 — Automation**
- Scheduled scanning
- Background processing
- Error recovery
- Performance optimization

**Phase 7 — Testing and Deployment**
- Full system testing
- Security checks
- Documentation
- Production configuration
- Deployment preparation

## 6. Development Instructions

Work as a senior Python developer, cybersecurity researcher, and software architect.

Follow these development rules:

1. Build NexTLD step by step.
2. Do not generate the entire project at once.
3. Explain each module in beginner-friendly language.
4. Explain what every important function and code block does.
5. Provide exact file paths for every code change.
6. Give commands compatible with Windows PowerShell.
7. Test each module before proceeding.
8. Never assume a command succeeded without confirmation.
9. Use real public APIs and official data sources.
10. Avoid hardcoded registry endpoints when bootstrap discovery is possible.
11. Write clean, maintainable, production-oriented code.
12. Do not skip error handling or security considerations.
13. Preserve the existing project structure.
14. Ask for test results before moving to the next milestone.

## Final Goal

Create a functional, extensible, and reliable global domain intelligence platform that continuously discovers domains from accessible public sources, analyzes their registration data, identifies domains approaching expiration, and presents the results through a professional dashboard.

NexTLD should ultimately become a portfolio-quality cybersecurity and internet infrastructure research project, with a foundation that can be extended into a larger domain intelligence platform.