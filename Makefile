.PHONY: install lint test eval demo run up down

install:
	pip install -e ".[dev]"

lint:
	ruff check . && mypy aic evals tests

test:
	pytest -q

eval:  ## offline gate: scripted fake model, no network
	python -m evals.run_eval

eval-seeds:
	python -m evals.run_eval --seeds 0,1,2,3,4 --out evals/results/seeds.json

demo:
	aic replay alert-storm-red-herring --approve --postmortem postmortems/alert-storm.md

run:
	uvicorn aic.main:app --reload

up:
	docker compose up --build -d

down:
	docker compose down -v
