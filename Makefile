.PHONY: eval eval-adversarial eval-stratified load-test run down migrate test lint

eval:
	docker compose -f docker-compose.eval.yml run --rm --build eval

eval-adversarial:
	docker compose -f docker-compose.eval.yml run --rm --build eval voxguard eval --dataset eval_datasets/adversarial_v1.jsonl

eval-stratified:
	docker compose -f docker-compose.eval.yml run --rm --build eval voxguard eval --stratified

load-test:
	uv run --frozen python -m tests.load.run_load_suite

run:
	@test -f .env || (echo "Missing .env file. Copy .env.example to .env and set credentials first." && exit 1)
	docker compose up --build -d --wait

down:
	docker compose down -v

migrate:
	uv run --frozen alembic upgrade head

test:
	uv run --frozen pytest -v

lint:
	uv run --frozen ruff check src tests migrations
	uv run --frozen mypy src
