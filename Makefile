.PHONY: install test engine dashboard

install:
	python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements-dev.txt

test:
	python3 -m pytest tests/unit tests/contract -q

engine:
	uvicorn engine.api:app --port 8000

dashboard:
	streamlit run dashboard/app.py
