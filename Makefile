.PHONY: test demo demo-json clean
test:
	python3 -m unittest discover -s tests -v
demo:
	bash demo/run_demo.sh
demo-json:
	python3 -m clawtrace --json --output alerts.jsonl run -- bash demo/malicious_worker.sh; \
	echo "--- alerts.jsonl ---"; cat alerts.jsonl
clean:
	rm -f alerts.jsonl; find . -name __pycache__ -type d -exec rm -rf {} +
