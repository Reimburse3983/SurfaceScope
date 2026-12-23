# Contributing

Create a feature branch, keep changes focused, add offline unit tests for new parsing and policy logic, and run `python -m unittest discover -s tests -v` before opening a pull request.

Provider adapters should use bounded requests, explicit timeouts, fixed endpoints, source attribution and graceful failures. New direct-to-target checks require a separately reviewed authorization and scoping design. Use synthetic fixtures in tests. Never commit keys, actual client data, or live assessment databases.
