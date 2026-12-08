.PHONY: up down test demo bench logs

up:            ## start the API (http://localhost:8800/docs) and the nginx mTLS lab
	docker compose up -d --build --wait api lab

down:          ## stop everything and delete CA state
	docker compose --profile tools down -v
	rm -rf demo/out

test:          ## run the test suite inside the OpenSSL 3.5 image
	docker compose build init
	docker compose run --rm --no-deps -T init pytest -q

demo:          ## clean end-to-end demo, output saved to docs/demo-output.txt
	bash demo/run_demo.sh

bench: up      ## benchmark classical vs post-quantum, output saved to bench/results.md
	docker compose run --rm -T client python bench/bench.py --out bench/results.md

logs:
	docker compose logs -f api lab
