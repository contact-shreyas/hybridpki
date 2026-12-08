.PHONY: up down test demo bench seed logs

API_PORT ?= 8800

up:            ## start the API + dashboard (http://localhost:8800) and the nginx mTLS lab
	docker compose up -d --build --wait api lab

down:          ## stop everything and delete CA state
	docker compose --profile tools down -v
	rm -rf demo/out

test:          ## run the test suite inside the OpenSSL 3.5 image
	docker compose build init
	docker compose run --rm --no-deps -T init pytest -q

demo:          ## clean end-to-end demo, output saved to docs/demo-output.txt
	bash demo/run_demo.sh

seed:          ## add sample certificates, a renewal and revocations (dashboard demo data)
	python3 demo/seed_dashboard.py --api http://localhost:$(API_PORT)

bench: up      ## benchmark classical vs post-quantum: bench/results.md + results.json
	docker compose run --rm -T client python bench/bench.py --seconds 5 --out bench/results.md

logs:
	docker compose logs -f api lab
