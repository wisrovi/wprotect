.PHONY: help test coverage lint format qa clean

help:
	@echo "wprotect Makefile targets:"
	@echo "  make test      - Run pytest suite inside isolated Docker container"
	@echo "  make coverage  - Run pytest coverage report (>=85%) inside Docker container"
	@echo "  make qa        - Run full lint, typecheck, security, and docstring QA in Docker"
	@echo "  make clean     - Remove temporary build artifacts and bytecode"

test:
	bash ./run_tests_docker.sh

coverage:
	bash ./run_coverage.sh

format:
	bash ./run_tests_docker.sh --format

qa:
	bash ./run_tests_docker.sh --qa

clean:
	rm -rf build dist *.egg-info src/*.egg-info htmlcov .coverage
	find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete 2>/dev/null || true
