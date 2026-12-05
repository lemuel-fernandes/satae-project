.PHONY: install dev data train test lint run api docker clean

install:
	python -m pip install -r requirements.txt

dev:
	python -m pip install -r requirements-dev.txt

data:
	python scripts/download_data.py

train:
	python scripts/train_models.py

test:
	pytest --cov=satae --cov-report=term-missing

lint:
	ruff check .

run:
	streamlit run app.py

api:
	uvicorn api:app --reload

docker:
	docker compose up --build

clean:
	python -c "import shutil, pathlib; [shutil.rmtree(p, ignore_errors=True) for p in pathlib.Path('.').rglob('__pycache__')]"
