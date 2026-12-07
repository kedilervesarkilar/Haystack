# Short commands for running Haystack in Docker.
# Reports land in ./out on your machine.

IMAGE := haystack
RUN   := docker run --rm -v "$(CURDIR)/out:/app/out" $(IMAGE)
SUITE := --suite examples.reqreview.suite:SUITE --derive

.PHONY: help build eager careful demo compare verify tamper report test shell clean dashboard dashboard-stop evidence

help:            ## list the commands
	@grep -E '^[a-z0-9-]+:.*##' $(MAKEFILE_LIST) | sed 's/:.*##/ -/'

build:           ## build the Docker image
	docker build -t $(IMAGE) .

eager: build     ## test the reckless example agent
	-$(RUN) run --target examples.reqreview.targets:eager $(SUITE) --replace --out out/eager

careful: build   ## test the careful example agent
	-$(RUN) run --target examples.reqreview.targets:careful $(SUITE) --replace --out out/careful

demo: eager careful compare verify  ## run both agents, compare them, check the log

compare:         ## compare the careful and eager runs
	-$(RUN) compare out/careful out/eager

verify:          ## check the eager audit log has not been changed
	$(RUN) verify out/eager/audit.jsonl

tamper:          ## change one value in the log, then show verify catching it
	sed -i.bak '5s/"duration_ms": [0-9.]*/"duration_ms": 99.9/' out/eager/audit.jsonl
	-$(RUN) verify out/eager/audit.jsonl
	mv out/eager/audit.jsonl.bak out/eager/audit.jsonl

report:          ## open the eager agent's HTML report
	@if command -v open >/dev/null 2>&1; then open out/eager/report.html; elif command -v xdg-open >/dev/null 2>&1; then xdg-open out/eager/report.html; else echo "Open out/eager/report.html in your browser"; fi

test: build      ## run the full test suite (about 5 minutes)
	docker run --rm --entrypoint python $(IMAGE) -m unittest discover -s tests

shell: build     ## open a shell inside the container
	docker run --rm -it -v "$(CURDIR)/out:/app/out" --entrypoint bash $(IMAGE)

clean:           ## delete the reports in ./out
	rm -rf out/eager out/careful

dashboard:       ## build and open the evidence dashboard at http://localhost:8080
	docker build -f Dockerfile.dashboard -t $(IMAGE)-dashboard .
	-docker rm -f $(IMAGE)-dashboard >/dev/null 2>&1
	docker run -d --name $(IMAGE)-dashboard -p 8080:80 $(IMAGE)-dashboard
	@sleep 1; if command -v open >/dev/null 2>&1; then open http://localhost:8080; elif command -v xdg-open >/dev/null 2>&1; then xdg-open http://localhost:8080; else echo "Dashboard running at http://localhost:8080"; fi

dashboard-stop:  ## stop the dashboard
	docker rm -f $(IMAGE)-dashboard

evidence:        ## export your eager and careful runs for "Import evidence" in the dashboard
	$(RUN) dashboard-data out/eager out/careful --out out/dashboard.json
	@echo "In the dashboard, choose Import evidence and pick out/dashboard.json"
