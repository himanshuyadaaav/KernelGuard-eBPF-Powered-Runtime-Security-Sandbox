test:
	python3 -m pytest -q
demo-setup:
	sh demo/setup_demo.sh
.PHONY: test demo-setup
