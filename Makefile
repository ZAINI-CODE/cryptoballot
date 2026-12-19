.PHONY: test run docker
test:
	python -m pytest tests -q
	python tests/ui_smoke.py
run:
	python -m streamlit run app.py
docker:
	docker build -t cryptoballot .
	docker run --rm -p 127.0.0.1:8501:8501 cryptoballot
