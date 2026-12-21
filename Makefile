.PHONY: install test engine dashboard

install:
	python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements-dev.txt

test:
	python3 -m pytest tests/unit tests/contract -q

engine:
	python3 -m uvicorn engine.api:app --host 127.0.0.1 --port 8000

dashboard:
	python3 -m streamlit run dashboard/app.py --server.address 127.0.0.1 --server.port 8501
