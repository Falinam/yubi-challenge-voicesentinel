.PHONY: run test dashboard
run:
	python3 -m src.evaluate
test:
	python3 -m unittest discover -v
dashboard:
	python3 -m src.live
