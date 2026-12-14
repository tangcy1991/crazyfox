# Development checks

## Local

Use PHP 8.2+ with cURL, OpenSSL and PDO. Install PDO SQLite for the tests and PDO MySQL for the MySQL integration.

```sh
composer install
php tests/run_tests.php
composer validate --strict
composer audit --locked --format=json
```

Tests use generated keys, mocked HTTP responses and isolated SQLite data. Keep those test-only markers and values separate from real app configuration.

## Dependency updates

From this subdirectory, run the local commands above. The repository-root Dependabot configuration checks this demo's Composer manifest and Dockerfile, plus repository workflows, weekly. Enable repository-level alerts and security updates separately in GitHub settings. Review and test generated PRs before merging.

`composer.lock` tracks Composer packages, including development dependencies. PHP extensions and operating-system packages are not covered by Composer audit.

## GitHub Actions

The workflow checks PHP syntax, runs tests, audits locked Composer packages and scans the built container with Trivy. The Composer job fails if its lock file is missing or invalid. The container gate fails on reported Critical or High vulnerabilities.

Artifacts include scan output and, for Composer, a UTC timestamp and source commit. Requested retention is 90 days, subject to repository limits. Running checks locally does not establish that remote CI or a container scan has passed.
